//! Linux programs that have children, on carrick. What each says and how it ends is what real Linux has said and done.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, LaunchSpec, Machine, MostThreads, Running, Stdin, Stdio, System};
use carrick_bare::{HangLimit, build_kernel};
use carrick_ladder::{
    early::{Early, SLICES},
    meetings::{Meetings, Met, Place},
    named,
    native::{
        Conversation, Linux, NativeRecord, RecordStatus, RunDigest, compare_run, early_record_of,
        record_of,
    },
    packed::ForCarrick,
    programs::{self, Case, TargetArch},
    rounds::{self, Cuts, Did, cut_of},
    run::{
        ANSWERS, Limits, beside_the_code, launch, launch_case, launch_case_with, launch_timed,
        status, watched,
    },
    times::MEMORY,
    toy::{InUse, WAS_APART},
};
use carrick_wire::{Count, Cursor, How, Out};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, ErrorKind, PipeReader, PipeWriter, Read, Write},
    iter,
    num::NonZeroU32,
    os::fd::{AsRawFd, FromRawFd},
    ptr, str,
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
const LIMIT: HangLimit = HangLimit::secs(120);
/// Far longer than one program takes.
const HANGS: HangLimit = HangLimit::secs(60);

fn alone(test: impl FnOnce() + Send + 'static) {
    alone_for(LIMIT, test)
}
fn alone_for(limit: HangLimit, test: impl FnOnce() + Send + 'static) {
    // A build that waits for another one isn't what the test is timed for.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(limit, test)
}
fn machine(cpus: u32, memory: u64) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel)
        .cpus(cpus)
        .memory(beside_the_code(memory));
    watched(machine.start(LIMIT.time() / 2).expect("a machine"))
}
/// Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
#[track_caller]
fn stop(machine: Machine) -> Counts {
    let stopped = machine.shutdown_counted(Duration::ZERO, ANSWERS.time());
    let counts = stopped.expect("every CPU halts");
    tells_nobody_twice(&counts);
    counts
}
/// What holds for every machine's whole life, with any number of CPUs, and whoever is faster.
#[track_caller]
fn tells_nobody_twice(counts: &Counts) {
    let count = |what: Count| counts.kernel[what as usize];
    // A CPU is woken for a thread that has just joined the queue. Whichever CPU takes that one out has switched to it, and a
    // machine doesn't end before its queue is empty. A CPU that is still awake needs no wake, so there may be far fewer.
    // `a_sleeping_cpu_is_woken_once` has the exact number, for a CPU that surely sleeps.
    let (wakes, switches) = (count(Count::Wake), count(Count::Switch));
    assert!(
        wakes <= switches,
        "{wakes} wakes, and only {switches} times a CPU has taken a thread"
    );
    // The host counts for itself how often it's called. So a call that the kernel forgets to count shows.
    let (rings, requests) = (count(Count::Doorbell), count(Count::Request));
    assert_eq!(
        rings, counts.doorbells,
        "how often the kernel says that it has called the host, and how often the host was called"
    );
    // Several requests may go together, and nobody calls for less than one.
    assert!(
        rings <= requests,
        "{rings} calls to the host for {requests} requests"
    )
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
fn does_as_on_linux(machine: &Machine, case: &Case, places: &[Place], meanwhile: impl FnMut()) {
    does_as(&record(case), machine, case, places, meanwhile)
}

/// The same, for a case whose record is told.
fn does_as(
    linux: &NativeRecord,
    machine: &Machine,
    case: &Case,
    places: &[Place],
    mut meanwhile: impl FnMut(),
) {
    let running = machine.run(launch_case(case)).expect("a launch");
    let (tell, ended) = channel();
    let waits = thread::spawn(move || tell.send(running.wait_with_output()));
    let since = Instant::now();
    let output = loop {
        match ended.recv_timeout(Duration::from_micros(200)) {
            Ok(output) => break output.expect("it runs"),
            Err(RecvTimeoutError::Timeout) if since.elapsed() < HANGS.time() => meanwhile(),
            Err(RecvTimeoutError::Timeout) => {
                let mut latest = Meetings::default();
                latest.look(machine);
                let (last, limit) = (latest.last_words(places), HANGS.time());
                let (name, cpus) = (case.name, machine.give_up(ANSWERS.time()));
                panic!("{name} hasn't ended after {limit:?}\n{last}{cpus}")
            }
            Err(RecvTimeoutError::Disconnected) => panic!("nobody waits for it any more"),
        }
    };
    waits.join().expect("it has told us").expect("we listen");
    let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
    let here = RunDigest::of(status(output.end), out, err);
    if let Err(why) = compare_run(linux, &linux.kernel, &here) {
        panic!(
            "{}: not as on Linux: {why:?}\n{}{}",
            case.name,
            String::from_utf8_lossy(out),
            String::from_utf8_lossy(err)
        )
    }
}

/// What Linux says to it.
fn record(case: &Case) -> NativeRecord {
    record_of(case, host()).expect("its record")
}

/// A case of a slice that isn't done, and what Linux says to it.
fn early(name: &str) -> (&'static Early, &'static Case, NativeRecord) {
    let its = |early: &'static Early| {
        let mut cases = early.run(host());
        Some((early, cases.find(|case| case.name == name)?))
    };
    let (early, case) = SLICES.iter().find_map(its).expect("it runs already");
    let now = Linux::taken(host(), early.image).expect("the runner's files are committed");
    let linux = early_record_of(case, host(), &now).expect("its record");
    (early, case, linux)
}

/// What a machine has done in its life, from its start to its end.
///
/// With one CPU all of it is exact. With two, a page that two processes have together and that both write to can cost two frames
/// more: one for the page, and one for the list of its 2 MiB, which they have together too. For each of them there are two ways to
/// that. Each process has found that it's shared, lets its lock go, and takes a frame for a copy:
///
/// - The other one is done with its copy before this one looks again. This one is the last who has the old one, and keeps it. Its
///   frame goes back, and is counted as [`Count::FrameUnused`].
/// - Both look again before either is done. Then there are two copies and not one, and nobody has the old one.
///
/// Both are right, because each process has a lock of its own. So whoever writes down numbers for two CPUs also says in
/// [`both_write`](Work::both_write) for how many pages that can happen, and [`Work::of`] takes out exactly what those two have
/// cost, and no more than that. `whoever_writes_first_copies` makes each order happen, and wants its exact copies and frames.
///
/// At such a page the parent has an entry, and its child has none. If the parent is first, that entry goes from every CPU. If the child is
/// first, the parent keeps the page and only gets its right back. arm64 tells every CPU of that too, and x86-64 nobody. So there one flush
/// is one right that came back, and here all are counted as if the parent had been first.
#[derive(Debug, PartialEq, Eq)]
struct Work {
    calls: u64,
    /// Because one of two processes writes to a page that both have.
    pages_copied: u64,
    /// Because one of two processes changes a page in 2 MiB of which both have the list.
    lists_copied: u64,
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
    rights_back: u64,
    requests: u64,
    doorbells: u64,
}
impl Work {
    /// Compared with what it should be, `want`. What a cut may have changed is as it should be: see [`rounds`].
    fn of(counts: &Counts, cpus: u32, want: &Work, cuts: Cuts) -> Work {
        let copied = [want.pages_copied, want.lists_copied];
        let shared = Shared {
            copied,
            rights_back: 0,
            after_an_end: 0,
            both_write: want.both_write,
        };
        let counts = &without_who_was_first(counts, cpus, shared);
        let count = |what: Count| counts.kernel[what as usize];
        let but_for_cuts = |what: Count, want: u64| {
            let whole = [Did::default(), Did::of(&counts.kernel, what)];
            match cut_of(cuts, what).each_did(1, whole, want as i64) {
                Ok(()) => want,
                Err(_) => count(what),
            }
        };
        Work {
            calls: count(Count::Call),
            pages_copied: count(Count::PageCopied),
            lists_copied: count(Count::ListCopied),
            frames: count(Count::FrameOut),
            both_write: want.both_write,
            alone: want.alone.as_ref().filter(|_| cpus == 1).map(|want| Alone {
                faults: but_for_cuts(Count::Fault, want.faults),
                flushes: but_for_cuts(Count::Flush, want.flushes),
                rights_back: but_for_cuts(Count::RightBack, want.rights_back),
                requests: count(Count::Request),
                doorbells: counts.doorbells,
            }),
        }
    }
}
/// What becomes of pages that two processes have.
///
/// Bare: all are counts.
struct Shared {
    /// So many pages and so many lists have to be copied.
    copied: [u64; 2],
    /// So often a right to write comes back whoever is first, because the other one has gone.
    rights_back: u64,
    /// So many of those at most come back after one child's end.
    after_an_end: u64,
    /// At so many pages both may meet: see [`Work`].
    both_write: u64,
}
/// The counts as they are if nobody meets anybody at a page that both write to, and the parent is always first there: see [`Work`].
///
/// On two CPUs a kernel that always made one copy too many for such a page would look as if they had met. On one CPU nobody
/// can meet, so there it shows.
#[track_caller]
fn without_who_was_first(counts: &Counts, cpus: u32, shared: Shared) -> Counts {
    let Shared {
        copied,
        rights_back,
        after_an_end,
        both_write,
    } = shared;
    let mut counts = counts.clone();
    counts.kernel = rounds::without_old_entries(&counts.kernel);
    let count = |what: Count| counts.kernel[what as usize];
    let unused = count(Count::FrameUnused);
    let [pages, lists] = copied;
    let twice = [(Count::PageCopied, pages), (Count::ListCopied, lists)]
        .map(|(what, copied)| count(what).saturating_sub(copied));
    let most = if cpus == 1 { 0 } else { both_write };
    let [pages, lists] = twice;
    assert!(
        pages <= most && lists <= most && unused + pages + lists <= 2 * most,
        "{unused} frames for nothing and {twice:?} copies too many, where {most} pages can cost one, and their lists too, and {copied:?} are to be copied"
    );
    // On one CPU only a cut lets the child be first.
    let tells = rounds::TELLS_OF_A_RIGHT;
    let rights = rounds::Rights {
        come_back: rights_back,
        after_an_end,
        copied_instead: pages,
    };
    let no_space_stays = rounds::as_if_no_space_stayed(&counts.kernel, rights, tells);
    if cpus == 1 {
        assert_eq!(
            count(Count::SpaceStays),
            0,
            "one CPU leaves no space behind"
        )
    }
    let (fair, child_was_first) =
        rounds::as_if_the_parent_was_first(&no_space_stays, rights_back, tells);
    let may_be_first = match cpus {
        1 => Did::of(&counts.kernel, Count::Flush).cuts as u64,
        _ => both_write,
    };
    let may_be_first = may_be_first.min(both_write);
    assert!(
        child_was_first <= may_be_first,
        "{child_was_first} rights came back beside {rights_back}, where a child can be first at {may_be_first} pages"
    );
    counts.kernel = fair;
    counts.kernel[Count::FrameUnused as usize] = 0;
    counts.kernel[Count::PageCopied as usize] -= pages;
    counts.kernel[Count::ListCopied as usize] -= lists;
    for what in [Count::FrameOut, Count::FrameBack] {
        counts.kernel[what as usize] -= unused + pages + lists
    }
    counts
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
/// The program's code and its words are the image's own pages. So they cost no frame and no copy, only a fault, in each process
/// that touches one: a new child has none of them in its map yet.
///
/// Both CPUs do the same work, but each has a file of its own. The one for x86-64 has a part that can be written to, its `.got`,
/// and it ends in the middle of a page. That page is copied at the launch, and the rest of it cleared: a copy and a frame more
/// than on arm64. In the second case process 1 compares its argument with a word. On x86-64 that word is in the code. On arm64
/// it's among the other words, and what compares it is on a second page of code: two faults more.
///
/// All parts of the program are in one list, and the stack is in another. Both processes change a page in each, so whoever comes
/// first needs a list of its own. In `first_child-child` that goes for both forks.
///
/// On arm64 no cut changes any of these: there `clone` returns without its stack, and the next access is a write in both processes.
#[test]
fn the_first_child() {
    const X86: bool = cfg!(target_arch = "x86_64");
    /// The page of the `.got`.
    const GOT: u64 = X86 as u64;
    let first = |alone| Work {
        calls: 7,
        pages_copied: 2 + GOT,
        lists_copied: 2,
        frames: 54 + GOT,
        both_write: 1,
        alone,
    };
    let second = |alone| Work {
        calls: 10,
        pages_copied: 3 + GOT,
        lists_copied: 4,
        frames: 64 + GOT,
        both_write: 2,
        alone,
    };
    let hosts = |faults, flushes| Alone {
        faults,
        flushes,
        rights_back: 0,
        requests: 11,
        doorbells: 7,
    };
    alone(move || {
        for round in 0..100 {
            let cpus = 1 + round % 2;
            let alone = |faults, flushes| (cpus == 1).then(|| hosts(faults, flushes));
            for (name, work) in [
                ("first_child", first(alone(8, 2))),
                (
                    "first_child-child",
                    second(alone(if X86 { 11 } else { 13 }, 4)),
                ),
            ] {
                let counts = as_on_linux(cpus, case(name));
                let cuts = if X86 { rounds::OF_A_FIRST_CHILD } else { &[] };
                let did = Work::of(&counts, cpus, &work, cuts);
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
        for case in named::asked(named::only_need_children(host())) {
            for cpus in [1, 2] {
                as_on_linux(cpus, case);
            }
        }
    })
}
/// What `against-docker` times with memory in use fits into the machine that it has there, 512 MiB too. All of that is written to
/// on carrick, the parent sees each of its own writes, and a child each page of its parent. Whatever else of ours it can tell how often
/// runs here too, and ends well. Here each has only a few rounds. `tests/images/closing.rs` has the lines of a shell.
#[test]
fn each_timed_program_runs() {
    alone(|| {
        let (mut others, mut with_threads) = (Vec::new(), Vec::new());
        let mut with_events = Vec::new();
        for timed in programs::TIMED {
            if timed.ours().is_none() || timed.rounds.is_none() {
                continue;
            }
            // Where a child comes after so many rounds, there are 5 children too.
            let every = timed.beside.and_then(|beside| beside.every);
            let each = every.map_or(1, |rounds| rounds.0);
            let rounds = programs::Rounds(5 * each);
            let few = programs::Timed {
                rounds: Some(rounds),
                ..*timed
            };
            let machine = machine(2, MEMORY);
            let running = machine.run(launch_timed(&few).expect("its image"));
            let output = running.expect("a launch").wait_with_output();
            let output = output.expect("it runs");
            let end = status(output.end);
            assert_eq!(end, RecordStatus::Exited(0), "{}", few.name);
            let says = String::from_utf8_lossy(&output.stdout.bytes);
            if timed.events.is_some() {
                assert_eq!(says, programs::Events::says(rounds), "{}", few.name);
                with_events.push(few.name)
            }
            match (timed.memory, timed.beside, timed.threads) {
                (Some(memory), _, _) => {
                    assert_eq!(says, programs::forks_says(5, memory), "{}", few.name)
                }
                (None, Some(beside), _) => {
                    assert_eq!(says, beside.says(rounds), "{}", few.name)
                }
                (None, None, Some(threads)) => {
                    let want = threads.says(rounds);
                    assert_eq!(says, want, "{}", few.name);
                    with_threads.push(few.name)
                }
                (None, None, None) if timed.events.is_some() => (),
                (None, None, None) => others.push(few.name),
            }
            stop(machine);
        }
        let want = [
            "events-signals",
            "events-set",
            "events-timer",
            "events-cpu-time",
            "events-beside-work",
            "events-beside-looks",
            "events-long-beside-looks",
        ];
        assert_eq!(with_events, want);
        assert_eq!(others, ["forks", "pingpong", "rewrite", "starts"]);
        let want = [
            "contended",
            "contended-long",
            "trees",
            "phases-20",
            "phases-100",
            "phases-500",
            "phases-change",
        ];
        assert_eq!(with_threads, want)
    })
}
/// What we expect of `trees` is what real Linux has said: with four threads, 8 levels and 20 trees.
#[test]
fn trees_writes_what_its_record_says() {
    let its = |early: &'static Early| {
        let mut cases = early.cases(host());
        Some((early.image, cases.find(|case| case.name == "trees")?))
    };
    let (image, case) = SLICES.iter().find_map(its).expect("it's a case");
    assert_eq!(case.args, ["4 8 20"]);
    let now = Linux::taken(host(), image).expect("the runner's files are committed");
    let record = early_record_of(case, host(), &now).expect("its record");
    let few = programs::InTheWay::InTheAllocator {
        count: 4,
        levels: 8,
    };
    let says = record.stdout.expect("a short one is in its record");
    let want = few.says(programs::Rounds(20));
    assert_eq!(want, says, "not what trees asks for");
}
/// The same for what it only measures, once.
#[test]
fn each_measured_program_runs() {
    alone(|| {
        let mut ran = 0;
        for timed in programs::MEASURED {
            let once = programs::Rounds(1);
            let (few, want) = match (timed.touches, timed.pairs) {
                (Some(touches), None) => {
                    // An eighth of its pages, because our own arm64 CPU has to get through them too.
                    let touches = programs::Touches { mib: 32, ..touches };
                    let few = programs::Timed {
                        rounds: Some(once),
                        touches: Some(touches),
                        ..*timed
                    };
                    (few, touches.says(once))
                }
                (None, Some(pairs)) => {
                    let few = programs::Timed {
                        rounds: Some(once),
                        ..*timed
                    };
                    (few, programs::pairs_says(once, pairs))
                }
                _ => panic!("{} is not a known measured row", timed.name),
            };
            let machine = machine(4, MEMORY);
            let running = machine.run(launch_timed(&few).expect("its image"));
            let output = running.expect("a launch").wait_with_output();
            let output = output.expect("it runs");
            let end = status(output.end);
            let says = String::from_utf8_lossy(&output.stdout.bytes);
            assert_eq!(end, RecordStatus::Exited(0), "{}: {says}", few.name);
            assert_eq!(says, want, "{}", few.name);
            stop(machine);
            ran += 1
        }
        assert_eq!(ran, programs::MEASURED.len(), "measured rows that ran")
    })
}
/// Each row with files that closes slice 6 (`programs::TIMED_FILES`) runs on carrick, in its tree, and finds again what it has written.
/// `images::closing` has the line of a shell.
#[test]
fn each_timed_program_with_files_runs() {
    alone(|| {
        let mut ran = Vec::new();
        for timed in programs::TIMED_FILES {
            let Some(files) = timed.files else {
                continue;
            };
            let rounds = programs::Rounds(2);
            let few = programs::Timed {
                rounds: Some(rounds),
                ..*timed
            };
            let machine = machine(2, MEMORY);
            let running = machine.run(launch_timed(&few).expect("its image"));
            let output = running.expect("a launch").wait_with_output();
            let output = output.expect("it runs");
            let says = String::from_utf8_lossy(&output.stdout.bytes);
            assert_eq!(says, files.says(rounds), "{}", few.name);
            assert_eq!(status(output.end), RecordStatus::Exited(0), "{}", few.name);
            stop(machine);
            ran.push(few.name)
        }
        assert_eq!(ran, ["files-small", "files-large"])
    })
}
/// Each 8-CPU row that closes slice 5 (`programs::TIMED_EIGHT`) runs on carrick and checks its own output, once.
#[test]
fn each_eight_cpu_program_runs() {
    alone(|| {
        let mut ran = 0;
        for timed in programs::TIMED_EIGHT {
            let once = programs::Rounds(1);
            let few = programs::Timed {
                rounds: Some(once),
                ..*timed
            };
            let want = match timed.name {
                "bytes-8-alone" => {
                    programs::bytes_alone_says(once, timed.alone.expect("bytes_alone"))
                }
                "shells-8" => "shells-8: 1600\n1 rounds\n".to_owned(),
                "reads-8" => "reads-8: 80000\n1 rounds\n".to_owned(),
                "pipelines-8" => "pipelines-8: 160000\n1 rounds\n".to_owned(),
                other => panic!("{other} is not a known 8-CPU row"),
            };
            let machine = machine(4, MEMORY);
            let running = machine.run(launch_timed(&few).expect("its image"));
            let output = running.expect("a launch").wait_with_output();
            let output = output.expect("it runs");
            let end = status(output.end);
            let says = String::from_utf8_lossy(&output.stdout.bytes);
            assert_eq!(end, RecordStatus::Exited(0), "{}: {says}", few.name);
            assert_eq!(says, want, "{}", few.name);
            stop(machine);
            ran += 1
        }
        assert_eq!(ran, programs::TIMED_EIGHT.len(), "8-CPU rows that ran")
    })
}
/// Exact counts for `bytes-8-alone`: 8 processes writing and reading 1 byte on their own pipe make
/// 16 syscalls per round, 0 wakes, and 0 trips to the host.
#[test]
fn bytes_alone_exact_counts() {
    alone(|| {
        let base = programs::TIMED_EIGHT
            .iter()
            .find(|timed| timed.name == "bytes-8-alone")
            .expect("bytes-8-alone is in TIMED_EIGHT");
        let run_rounds = |rounds: u32| {
            let timed = programs::Timed {
                rounds: Some(programs::Rounds(rounds)),
                ..*base
            };
            let m = machine(1, MEMORY);
            let output = m
                .run(launch_timed(&timed).expect("its image"))
                .expect("a launch")
                .wait_with_output()
                .expect("it runs");
            assert_eq!(status(output.end), RecordStatus::Exited(0));
            assert_eq!(
                String::from_utf8_lossy(&output.stdout.bytes),
                programs::bytes_alone_says(programs::Rounds(rounds), 8)
            );
            stop(m)
        };
        let one = run_rounds(1);
        let more = run_rounds(101);
        let diff =
            |what: Count| more.kernel[what as usize] as i64 - one.kernel[what as usize] as i64;
        assert_eq!(diff(Count::Call), 100 * 8 * 2, "16 calls per round");
        for zero in [
            Count::Request,
            Count::Reply,
            Count::Wake,
            Count::UnknownCall,
            Count::FrameUnused,
        ] {
            assert_eq!(diff(zero), 0, "{zero:?} must stay 0 per round");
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
    alone(|| has_all_its_calls(&as_on_linux(2, case("targets"))))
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
/// `kill` reaches a group whether or not its leader is there, and everybody in every session. Whoever forks as it comes takes all its
/// children along: the program says so itself, and that some were in the middle of it.
#[test]
fn a_signal_reaches_a_whole_group() {
    alone(|| {
        for cpus in [1, 2, 4] {
            as_on_linux(cpus, case("packs"));
        }
    })
}
/// Programs that end each other, and themselves, with signals and pipes together. In `kills` a child computes, reads, waits or has
/// ended. In `pipes` a writer's reader goes, and in `sleepers` somebody is killed at a pipe where others sleep too.
///
/// With one CPU nobody takes that from a child that computes: there are no time slices before slice 4. So `kills` needs two.
#[test]
fn programs_that_end_each_other() {
    let rows: [(_, &[u32]); 5] = [
        ("kills", &[2, 4]),
        ("kills-sigpipe", &[1, 2, 4]),
        ("kills-abort", &[1, 2, 4]),
        ("pipes", &[1, 2, 4]),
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
/// `orphans`: two parents end at the same moment, each with eighty children, and process 1 hears of all of them, 60 times.
///
/// A parent leaves process 1 at most 16 children in one hold of the family's lock, so it needs five or more. **The two meet if the
/// other one comes in between,** and `TwoLeaveAtOnce` is noticed only then. In 60 runs with 60 rounds each it was noticed 60 times on 2
/// CPUs, 60 times on 3, and 59 times on 4 (KVM, x86-64). So all three are here.
#[test]
fn two_parents_end_at_the_same_moment() {
    alone(|| {
        for cpus in 1..=4 {
            as_on_linux(cpus, case("orphans"));
        }
    })
}
/// Process 1 ends, and everybody else has to go: children that fork without a pause, one that computes, one that sleeps in a `read`,
/// and one that waits for a child of its own. The run ends with process 1's code.
///
/// Whoever computes in `init` keeps its CPU for ever, because there are no time slices before slice 4. So that one needs two.
#[test]
fn a_run_ends_with_its_first_process() {
    alone(|| {
        for cpus in [1, 2, 4] {
            as_on_linux(cpus, case("orphans-crowd"));
        }
        for cpus in [2, 4] {
            as_on_linux(cpus, case("init"));
        }
    })
}
/// Process groups and sessions, with every error of `setpgid` and `setsid`: 88 lines, each with an answer.
#[test]
fn groups_and_sessions_as_on_linux() {
    alone(|| {
        for cpus in [1, 2, 4] {
            as_on_linux(cpus, case("groups"));
        }
    })
}
/// A wait for a group sleeps on when the last child in there goes, and it looks again only when somebody ends that it means.
///
/// Runs on one CPU; `programs/regroup.rs` asks `/proc` whether process 1 sleeps in its wait. `what_a_sleeper_hears` in `family.rs` has far more cases.
///
/// In `regroup-ignored` process 1 ignores SIGCHLD. Not here yet is a wait that only a handler ends after the last child has gone, which
/// says ECHILD on Linux and not EINTR: slice 5.
#[test]
fn a_wait_sleeps_on_when_a_child_leaves_its_group() {
    alone(|| {
        as_on_linux(1, case("regroup"));
        as_on_linux(1, case("regroup-ignored"));
    })
}
/// `clone` with nothing that the child sends when it ends, or with the number of another signal than SIGCHLD. A plain wait doesn't see
/// such a child. The parent is process 1, so it lives through the signal.
///
/// That is two parts of `clones`, of three lines each. All others need more of `clone` than there is yet.
#[test]
fn a_child_that_doesnt_send_sigchld_is_as_on_linux() {
    let part = |said: &str, first: &str| -> String {
        let lines = said.lines().skip_while(|line| !line.starts_with(first));
        lines.take(3).flat_map(|line| [line, "\n"]).collect()
    };
    alone(move || {
        let case = case("clones");
        let linux = record_of(case, host()).expect("its record");
        let linux = linux.stdout.expect("it's short");
        for cpus in [1, 2] {
            let machine = machine(cpus, 64 << 20);
            let running = machine.run(launch(case.spec(), case.args));
            let output = running.expect("a launch").wait_with_output();
            let here = output.expect("it runs").stdout.bytes;
            for with in ["nobody", "it with SIGTERM's number"] {
                let first = format!("a child that tells {with} ");
                let want = part(&linux, &first);
                assert_eq!(want.lines().count(), 3, "{first}");
                let here = part(&String::from_utf8_lossy(&here), &first);
                assert_eq!(here, want, "what carrick says, on {cpus} CPUs")
            }
            stop(machine);
        }
    })
}
/// What `wait4` and `waitid` say when something is wrong with them, and what they have done by then: `waits` says so for 40 cases.
#[test]
fn waits_say_what_linux_says() {
    alone(|| {
        for cpus in [1, 2] {
            as_on_linux_with(cpus, 64 << 20, case("waits"));
        }
    })
}
/// The first one that talks to its child: a byte goes there and back 5,000 times, and the child ends when its parent closes the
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
/// On KVM (x86-64) that needs 84 MiB, with one CPU or two. With less, some children are killed, and it says how many are left.
#[test]
fn thousand() {
    alone(|| {
        for cpus in [1, 2, 4] {
            has_all_its_calls(&as_on_linux_with(cpus, 128 << 20, case("thousand")))
        }
    })
}
fn has_all_its_calls(counts: &Counts) {
    assert_eq!(gaps(counts), 0, "it asks for what nobody has written")
}
/// Calls that aren't written.
fn gaps(counts: &Counts) -> u64 {
    counts.kernel[Count::UnknownCall as usize]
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
/// These have to meet, and so often. Only the first process waits, so two waits never can. It's also the only one that kills, and it
/// does so 800 times in a storm and not thousands of times. So those two have to meet an end or a fork less often.
const HAVE_TO_MEET: [([&str; 2], u64); 12] = [
    (["exec", "exec"], 1_000),
    (["exec", "exit"], 1_000),
    (["exec", "fork"], 1_000),
    (["exec", "kill"], 1_000),
    (["exec", "wait"], 1_000),
    (["exit", "exit"], 1_000),
    (["exit", "fork"], 1_000),
    (["exit", "kill"], 300),
    (["exit", "wait"], 1_000),
    (["fork", "fork"], 1_000),
    (["fork", "kill"], 300),
    (["fork", "wait"], 1_000),
];
/// Far more rounds than that takes.
const MOST_ROUNDS: u32 = 100;
/// After so many, somebody has met on any checked kernel, also if others keep the host busy. The one that ships notes nothing, so there
/// `storm` would only go on until its last round.
const FIRST_ROUNDS: u32 = 3;
/// More than the host may have. If others keep the host busy, it seldom runs two of our CPUs at the same moment, and then only two that
/// run can meet. Of 8 there are such two far more often than of 4 (#4954).
const STORM_CPUS: u32 = 8;
/// The storms: 2,000 children in each, and each child comes to its end in one of five ways. `programs/storm.rs` has them. Each says
/// something, and every end is heard, as on Linux.
///
/// The second one has only children that end by themselves. In the whole one so many become other programs that the rest seldom meet
/// each other.
const STORMS: [&str; 2] = ["storm", "storm-exit-orphan"];
fn for_a_storm(cpus: u32) -> (Machine, Vec<Place>) {
    let machine = machine(cpus, 128 << 20);
    let places = places(&machine, "storm");
    (machine, places)
}
/// One CPU goes from one to the next at any instruction, and many are at it side by side. The kernel that ships does this too. How
/// much happened at the same moment only a checked one can say: that is `storm`.
#[test]
fn a_storm_on_one_cpu_and_on_many() {
    alone(|| {
        for cpus in [1, STORM_CPUS] {
            let (machine, places) = for_a_storm(cpus);
            for case in STORMS.map(case) {
                does_as_on_linux(&machine, case, &places, || ())
            }
            has_all_its_calls(&stop(machine))
        }
    })
}
/// A storm that is too small for two CPUs to do anything at the same moment shows nothing. So this counts the calls of which one
/// had what the other one wanted at that moment, and begins again until each of these pairs has met so often.
///
/// A `fork` meets a `kill` because the program aims: process 1 kills when a child has said that it forks now. On KVM (x86-64) with 8
/// CPUs this takes 3 rounds, and with 32 busy processes beside it 8 to 16.
#[test]
fn storm() {
    let cpus = thread::available_parallelism().expect("the host says so");
    assert!(
        cpus.get() > 1,
        "this host has one CPU for us, and on that no two calls can meet"
    );
    alone(|| {
        let (machine, places) = for_a_storm(STORM_CPUS);
        let mut met = Met::default();
        let short = |met: &Met| {
            let mut all = HAVE_TO_MEET.iter();
            all.any(|(pair, so_often)| met.times(*pair) < *so_often)
        };
        for round in 1.. {
            for case in STORMS.map(case) {
                let mut meetings = Meetings::from_now_on(&machine);
                does_as_on_linux(&machine, case, &places, || meetings.look(&machine));
                met.add(meetings.met(&places));
                let (name, lost) = (case.name, meetings.lost());
                eprintln!("round {round}, after {name}: {met:?}. {lost} notes of it are lost")
            }
            if !short(&met) {
                break;
            }
            // `ships` knows these words. No round says them, so they only come if all went well until here.
            assert!(
                round < FIRST_ROUNDS || !met.is_empty(),
                "nobody has met in {round} rounds, so this kernel notes nothing"
            );
            assert!(
                round < MOST_ROUNDS,
                "too few have met after {round} rounds: {met:?}"
            )
        }
        assert_eq!(met.times(["wait", "wait"]), 0, "only one process waits");
        has_all_its_calls(&stop(machine))
    })
}

/// Each asks one call, or a family of them, what its manual page promises. Those that still lack something are on the list that
/// `every_form_of_every_program` looks after, so here nobody has to skip one by hand. `getrandom` has a buffer of 32 MiB.
#[test]
fn programs_from_the_manuals() {
    alone(|| {
        for case in named::asked(named::from_the_manuals(host())) {
            let cpus_of = carrick_ladder::facts::cases()
                .find(|its| its.case.name == case.name)
                .map_or(carrick_ladder::facts::Cpus::Any, |its| its.cpus);
            let counts_of_cpus: &[u32] = match cpus_of {
                carrick_ladder::facts::Cpus::Any => &[1, 2],
                carrick_ladder::facts::Cpus::One(_) => &[1],
                carrick_ladder::facts::Cpus::Two(_) => &[2],
            };
            for &cpus in counts_of_cpus {
                let counts = as_on_linux_with(cpus, 128 << 20, case);
                let (name, without) = (case.name, programs::does_without(case, host()));
                assert_eq!(gaps(&counts), without, "what {name} does without")
            }
        }
    })
}

/// A process ends, and 3,000 children get another parent, and most of them a signal. The kernel counts its steps in each hold of its one
/// lock, and stops if there are too many. Meanwhile some children begin to want the signal, and others don't want it any more.
///
/// Whether they meet their parent's end is up to the CPUs. The scenarios of `exits.rs` in `carrick-kernel` force every order.
#[test]
fn three_thousand_hear_of_one_end() {
    const SAYS: &str = "thousands want a signal
  died of it, or asked too late 2000
  wanted none any more 1000
  all others 0
";
    let case = Case {
        args: &["thousands"],
        ..Case::plain("heirs")
    };
    alone(move || {
        for cpus in [1, 4] {
            let machine = machine(cpus, 1 << 30);
            let running = machine.run(launch_case(&case)).expect("a launch");
            let output = running.wait_with_output().expect("it runs");
            let said = String::from_utf8_lossy(&output.stdout.bytes);
            assert_eq!(said, SAYS, "on {cpus} CPUs: {:?}", output.end);
            assert_eq!((output.end.how, output.end.code), (How::Exited, 0));
            stop(machine);
        }
    })
}

/// An orphan has a thousand processes above it, and goes to process 1, or to one that is halfway up or nearly at the top. However far that is,
/// no hold of the kernel's lock is too long.
#[test]
fn an_orphan_goes_a_long_way_up() {
    const SAYS: &str = "whose child an orphan is, 0 for the one above them all
  nobody wants it 0
  number 1 does 1
  number 1 does, and one half the way up 500
  number 1 says so once all are there 1
  and takes it back then 0
";
    let case = Case {
        args: &["deep"],
        ..Case::plain("nested")
    };
    alone(move || {
        for cpus in [1, 2, 4] {
            let machine = machine(cpus, 1 << 30);
            let running = machine.run(launch_case(&case)).expect("a launch");
            let output = running.wait_with_output().expect("it runs");
            let said = String::from_utf8_lossy(&output.stdout.bytes);
            assert_eq!(
                said, SAYS,
                "whose child an orphan is: not as on Linux, on {cpus} CPUs: {:?}",
                output.end
            );
            assert_eq!((output.end.how, output.end.code), (How::Exited, 0));
            stop(machine);
        }
    })
}

/// The old carrick's programs about files, memory and limits. Most look for files that every image has.
#[test]
fn old_programs_find_what_they_look_for() {
    /// `rlimitasdata` forks with 48 MiB that it may write to, and a fork wants that much memory to be there. Of 64 MiB a kernel with
    /// all the planted mistakes in it leaves less.
    const ENOUGH: u64 = 72 << 20;
    alone(|| {
        for name in [
            "accessx",
            "closedstdio",
            "devnullseek",
            "etchostnamefile",
            "execfatalstatus",
            "execvenonutf8",
            "forkserial",
            "forkserial-dirty",
            "hugepage",
            "mapfixed",
            "mapfixedfork",
            "mmaptrimprotect",
            "mmapv8align",
            "mremap",
            "mremapgrow",
            "openempty",
            "recursionguard",
            "rlimitasdata",
            "rlimitnofile",
            "rosharedbus",
            "selfhostnameresolve",
        ] {
            for cpus in [1, 2, 4] {
                as_on_linux_with(cpus, ENOUGH, case(name));
            }
        }
    })
}
/// A program's first handler needs room for a signal's frame, and arm64's is longer than a page. The handler runs, and goes back to
/// where its program was, though no two free frames of the machine are side by side.
#[test]
fn a_handler_needs_no_neighbours() {
    alone(|| {
        let (_, case, linux) = early("first_handler");
        for cpus in [1, 2] {
            let machine = machine(cpus, 64 << 20);
            let mut hoard = machine
                .run(LaunchSpec {
                    stdin: Stdin::Piped,
                    stdout: Stdio::Piped,
                    ..launch(programs::named("toy_hoards"), &[])
                })
                .expect("a launch");
            let mut out = hoard.take_stdout().expect("a pipe");
            out.read_exact(&mut [0]).expect("it says so");
            does_as(&linux, &machine, case, &[], || ());
            drop(hoard.take_stdin());
            let end = hoard.wait().expect("it ends");
            let were_apart = (How::Exited, WAS_APART);
            let had = (end.how, end.code);
            assert_eq!(had, were_apart, "two frames were side by side");
            stop(machine);
        }
    })
}

/// Two containers in one machine, each with a limit of its own: `docker run --pids-limit`. `task_limit` fills its container up to what it has been told,
/// and says what Linux says for any limit.
#[test]
fn a_container_has_as_many_as_its_starter_says() {
    alone(|| {
        let machine = machine(2, 64 << 20);
        let limited = |most: u32| {
            let most_threads = NonZeroU32::new(most).map(MostThreads::of);
            let launch = launch(programs::named("task_limit"), &[&most.to_string()]);
            let launch = LaunchSpec {
                most_threads,
                ..launch
            };
            machine.run(launch).expect("a launch")
        };
        let both = [13, 31].map(limited);
        let (_, _, linux) = early("task_limit");
        for (running, most) in both.into_iter().zip([13, 31]) {
            let output = running.wait_with_output().expect("it runs");
            let said = String::from_utf8(output.stdout.bytes).expect("words");
            assert_eq!(Some(said), linux.stdout, "how many it has made, of {most}")
        }
        stop(machine);
    })
}
/// This case, with another input than its own.
fn gets(case: &Case, stdin: Stdin) -> LaunchSpec {
    LaunchSpec {
        stdin,
        ..launch_case(case)
    }
}
fn reads(stdin: Stdin) -> LaunchSpec {
    gets(case("reads_input"), stdin)
}
/// And with a pipe that somebody has to write into.
fn reads_a_pipe(machine: &Machine) -> (Running, PipeWriter) {
    gets_a_pipe(machine, case("reads_input"))
}
fn gets_a_pipe(machine: &Machine, case: &Case) -> (Running, PipeWriter) {
    let mut running = machine.run(gets(case, Stdin::Piped)).expect("a launch");
    let writes = running.take_stdin().expect("nobody has it yet");
    (running, writes)
}
/// From now on, this is our own standard input. No other test here uses that, and there is only one at a time.
fn is_our_input(file: &impl AsRawFd) {
    // SAFETY: both are open, and nobody here has the old one.
    let done = unsafe { libc::dup2(file.as_raw_fd(), 0) };
    assert_eq!(done, 0, "{}", io::Error::last_os_error());
}
/// A program does what it does on Linux, also if its bytes come through a pipe, in pieces of any length. That may be a pipe of its
/// own, or this process's standard input.
#[test]
fn an_input_comes_through_a_pipe() {
    comes_through_a_pipe("reads_input")
}
/// A program reading a named pipe (FIFO) as its standard input hears its end whether that came before the read, came
/// while the program waited, or followed a full stream of bytes.
#[test]
fn an_input_comes_through_a_named_pipe() {
    use std::{
        ffi::CString,
        os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    struct TempFifo(PathBuf);
    impl TempFifo {
        fn new(tag: &str) -> TempFifo {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("carrick-children-{tag}-{}-{n}", std::process::id()));
            drop(std::fs::remove_file(&path));
            let c_path = CString::new(path.as_os_str().as_bytes()).expect("fifo path");
            // SAFETY: `c_path` is NUL-terminated and creates a temporary FIFO for this test.
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), libc::S_IRUSR | libc::S_IWUSR) };
            assert_eq!(rc, 0, "mkfifo: {}", io::Error::last_os_error());
            TempFifo(path)
        }
    }
    impl Drop for TempFifo {
        fn drop(&mut self) {
            drop(std::fs::remove_file(&self.0));
        }
    }
    fn clear_nonblock(file: &File) {
        let fd = file.as_raw_fd();
        // SAFETY: `F_GETFL` and `F_SETFL` operate on an open descriptor owned by this test.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            assert!(flags >= 0, "F_GETFL: {}", io::Error::last_os_error());
            assert_eq!(
                libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK),
                0,
                "F_SETFL: {}",
                io::Error::last_os_error()
            );
        }
    }
    fn open_fifo_pair(fifo: &TempFifo, reader_nonblock: bool) -> (File, File) {
        let reader = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo.0)
            .expect("open fifo reader");
        let writer = File::options()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo.0)
            .expect("open fifo writer");
        if !reader_nonblock {
            clear_nonblock(&reader);
        }
        clear_nonblock(&writer);
        (reader, writer)
    }
    fn wait_output_within(
        machine: &Machine,
        running: Running,
        limit: Duration,
        why: &str,
    ) -> carrick::Output {
        let (tell, ended) = channel();
        let waits = thread::spawn(move || {
            let _ = tell.send(running.wait_with_output());
        });
        match ended.recv_timeout(limit) {
            Ok(output) => {
                waits.join().expect("wait thread");
                output.expect("it runs")
            }
            Err(RecvTimeoutError::Timeout) => {
                let cpus = machine.give_up(ANSWERS.time());
                let _ = waits.join();
                panic!("{why} after {limit:?}\n{cpus}")
            }
            Err(RecvTimeoutError::Disconnected) => panic!("wait thread panicked"),
        }
    }

    alone(|| {
        const WAIT: Duration = Duration::from_secs(15);

        // 1. The end came before the program started reading (blocking and non-blocking reader).
        for nonblock in [false, true] {
            let fifo = TempFifo::new("before");
            let (reader, writer) = open_fifo_pair(&fifo, nonblock);
            drop(writer);
            let machine = machine(1, 64 << 20);
            is_our_input(&reader);
            drop(reader);
            let running = machine.run(reads(Stdin::Inherit)).expect("a launch");
            let output = wait_output_within(
                &machine,
                running,
                WAIT,
                "a program didn't hear a named pipe's end that came before the read",
            );
            let said = String::from_utf8_lossy(&output.stdout.bytes);
            assert!(
                said.contains("ten 0\n"),
                "expected EOF on first read (nonblock={nonblock}), got:\n{said}"
            );
            stop(machine);
        }

        // 2. The end comes while the program waits for more bytes.
        {
            let fifo = TempFifo::new("during");
            let (reader, mut writer) = open_fifo_pair(&fifo, false);
            let machine = machine(1, 64 << 20);
            is_our_input(&reader);
            drop(reader);
            let mut running = machine
                .run(LaunchSpec {
                    stdout: Stdio::Piped,
                    ..reads(Stdin::Inherit)
                })
                .expect("a launch");
            let out = BufReader::new(running.take_stdout().expect("a pipe"));
            let (tell_line, lines) = channel();
            let reader_thread = thread::spawn(move || {
                for line in out.lines() {
                    let line = line.expect("text");
                    if tell_line.send(line).is_err() {
                        break;
                    }
                }
            });

            // `reads_input` reads 10 bytes, prints `none 0`, and then blocks in `readv(0, ..., 8)`.
            writer
                .write_all(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
                .expect("write first 10");
            let deadline = Instant::now() + WAIT;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match lines.recv_timeout(left) {
                    Ok(line) if line == "none 0" => break,
                    Ok(_) => {}
                    Err(_) => {
                        let cpus = machine.give_up(ANSWERS.time());
                        panic!(
                            "reads_input didn't reach `none 0` before closing the named pipe\n{cpus}"
                        );
                    }
                }
            }
            assert!(
                matches!(
                    lines.recv_timeout(Duration::from_millis(50)),
                    Err(RecvTimeoutError::Timeout)
                ),
                "reads_input proceeded before the named pipe's writer closed"
            );
            drop(writer);
            let deadline = Instant::now() + WAIT;
            let mut saw_eof = false;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match lines.recv_timeout(left) {
                    Ok(line) => {
                        if line == "into two 0" {
                            saw_eof = true;
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                    Err(RecvTimeoutError::Timeout) => {
                        let cpus = machine.give_up(ANSWERS.time());
                        panic!(
                            "a program waiting on a named pipe didn't hear the named pipe's end after {WAIT:?}\n{cpus}"
                        );
                    }
                }
            }
            assert!(saw_eof, "reads_input didn't see `into two 0` on EOF");
            reader_thread.join().expect("stdout reader");
            let _end = running.wait().expect("it runs");
            stop(machine);
        }

        // 3. Full 200,000-byte run through a named pipe matches real Linux.
        let case = case("reads_input");
        let all = case.input.bytes().expect("it has some");
        let linux = record_of(case, host()).expect("its record");
        for (cpus, piece) in [(1, all.len()), (2, 100)] {
            let fifo = TempFifo::new("stream");
            let (reader, mut writes) = open_fifo_pair(&fifo, false);
            let machine = machine(cpus, 64 << 20);
            is_our_input(&reader);
            drop(reader);
            let running = machine.run(gets(case, Stdin::Inherit)).expect("a launch");
            let all = all.clone();
            let writer = thread::spawn(move || {
                all.chunks(piece)
                    .try_for_each(|some| writes.write_all(some))
            });
            let output = wait_output_within(
                &machine,
                running,
                Duration::from_secs(20),
                "a program reading a named pipe didn't hear the named pipe's end",
            );
            writer.join().unwrap().expect("it reads all of it");
            let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
            let here = RunDigest::of(status(output.end), out, err);
            compare_run(&linux, &linux.kernel, &here).expect("as on Linux");
            stop(machine);
        }

        // 4. `hears_letters` over a named pipe: guest `O_NONBLOCK` (`EAGAIN`), `FIONREAD`, children sharing the same
        //    input, killed waiters, 200,000 bytes, and EOF match real Linux.
        {
            let (early, case, linux) = early("hears_letters");
            let image = ForCarrick::new(early, host()).expect("its image");
            for cpus in [1, 2] {
                let fifo = TempFifo::new("hears-letters");
                let (reader, writer) = open_fifo_pair(&fifo, false);
                let machine = machine(cpus, 256 << 20);
                is_our_input(&reader);
                drop(reader);
                let mut launch = image.launch(case);
                launch.stdin = Stdin::Inherit;
                launch.stdout = Stdio::Piped;
                let mut running = machine.run(launch).expect("a launch");
                let says = running.take_stdout().expect("a pipe");
                let talk = thread::spawn(move || {
                    let mut talk = Conversation::new(says, writer);
                    let mut said = Vec::new();
                    talk.read_to_end(&mut said).map(|_| said)
                });
                let mut output = wait_output_within(
                    &machine,
                    running,
                    Duration::from_secs(30),
                    "hears_letters over a named pipe didn't finish",
                );
                output.stdout.bytes = talk.join().expect("conversation thread").expect("a pipe");
                let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
                let here = RunDigest::of(status(output.end), out, err);
                compare_run(&linux, &linux.kernel, &here).expect("as on Linux");
                stop(machine);
            }
        }
    })
}
/// One that only counts them for a while gets all pieces too, up to nearly 64 KiB.
#[test]
fn an_input_that_nobody_reads_goes_on() {
    comes_through_a_pipe("counts_input")
}
fn comes_through_a_pipe(name: &'static str) {
    alone(move || {
        let case = case(name);
        let all = case.input.bytes().expect("it has some");
        let linux = record_of(case, host()).expect("its record");
        for (cpus, piece, is_ours) in [
            (1, all.len(), false),
            (2, all.len(), false),
            (2, 100, false),
            (1, all.len(), true),
            (2, 100, true),
        ] {
            let machine = machine(cpus, 64 << 20);
            let (running, mut writes) = if is_ours {
                let (reads_it, writes) = io::pipe().expect("a pipe");
                is_our_input(&reads_it);
                (machine.run(gets(case, Stdin::Inherit)), writes)
            } else {
                let (running, writes) = gets_a_pipe(&machine, case);
                (Ok(running), writes)
            };
            let all = all.clone();
            let writer = thread::spawn(move || {
                all.chunks(piece)
                    .try_for_each(|some| writes.write_all(some))
            });
            let output = running.expect("a launch").wait_with_output();
            let output = output.expect("it runs");
            writer.join().unwrap().expect("it reads all of it");
            let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
            let here = RunDigest::of(status(output.end), out, err);
            compare_run(&linux, &linux.kernel, &here).expect("as on Linux");
            stop(machine);
        }
    })
}
/// This process has a terminal, and nobody types. A program that waits for that can be killed. What somebody types then is for the
/// next one, and while that waits for more, the machine can stop.
#[test]
fn a_terminal_where_nobody_types() {
    alone(|| {
        let (mut types, terminal) = terminal();
        is_our_input(&terminal);
        let machine = machine(2, 64 << 20);
        let killed = machine.run(reads(Stdin::Inherit)).expect("a launch");
        killed.loaded().expect("it starts");
        killed.kill(ANSWERS.time()).expect("the kernel answers");
        assert_eq!(killed.wait().expect("it runs").how, How::Killed);
        types.write_all(b"typed\n").expect("a terminal");
        let mut next = machine
            .run(LaunchSpec {
                stdout: Stdio::Piped,
                ..reads(Stdin::Inherit)
            })
            .expect("a launch");
        let said = BufReader::new(next.take_stdout().expect("a pipe"));
        let mut lines = said.lines().map(|line| line.expect("text"));
        let first = lines.find(|line| line.starts_with("ten "));
        assert_eq!(
            first.as_deref(),
            Some("ten 6"),
            "how much its first read got"
        );
        stop(machine);
        drop(next)
    })
}
/// A new terminal. What is written to the first one is what somebody types at the second.
fn terminal() -> (File, File) {
    let mut both = [0; 2];
    let [first, second] = &mut both;
    let (name, how, size) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
    // SAFETY: it fills in two numbers. The other three may be missing.
    let done = unsafe { libc::openpty(first, second, name, how, size) };
    assert_eq!(done, 0, "{}", io::Error::last_os_error());
    // SAFETY: they are new, and nobody else has them.
    let [first, second] = both.map(|fd| unsafe { File::from_raw_fd(fd) });
    (first, second)
}
/// Nobody ever writes what the program waits for. It can be killed all the same, and the machine can stop. Whoever has the other end
/// finds at once that nobody reads any more.
///
/// Sometimes the program hasn't got as far as its `read` yet. `a_reader_is_killed_and_the_next_gets_its_bytes` in `tests/inputs.rs`
/// kills one that surely waits.
#[test]
fn an_input_that_never_comes() {
    fn nobody_reads(mut writes: PipeWriter) {
        let why = writes.write_all(b"x");
        let why = why.expect_err("somebody reads it");
        assert_eq!(why.kind(), ErrorKind::BrokenPipe);
    }
    alone(|| {
        let machine = machine(2, 64 << 20);
        for _ in 0..50 {
            let (running, writes) = reads_a_pipe(&machine);
            running.loaded().expect("it starts");
            running.kill(ANSWERS.time()).expect("the kernel answers");
            let end = running.wait().expect("it runs");
            assert_eq!(end.how, How::Killed);
            nobody_reads(writes);
        }
        let (running, writes) = reads_a_pipe(&machine);
        running.loaded().expect("it starts");
        stop(machine);
        nobody_reads(writes);
        drop(running);
    })
}

/// What the whole kernel has in use, once nobody does anything any more but the program that asks. Its own is in it too.
fn in_use(machine: &Machine) -> Out {
    count(machine).out
}
fn count(machine: &Machine) -> InUse {
    let toy = machine.run(launch(programs::named("toy_counts"), &[]));
    let output = toy.expect("a launch").wait_with_output().expect("it runs");
    assert_eq!((output.end.how, output.end.code), (How::Exited, 0));
    let mut said = Cursor::new(&output.stdout.bytes);
    let count = said.take().expect("four numbers");
    assert!(said.is_empty());
    count
}
/// A program whose children have come and gone. It has said so, and now it writes to its other output, which nobody reads. So it
/// lives, and has nothing left to do.
struct Parent {
    running: Running,
    fills: PipeReader,
}
impl Parent {
    /// `ends` with these arguments: how its children end, and how many it has.
    fn of(machine: &Machine, args: &'static [&'static str; 2]) -> Parent {
        let [how, children] = args;
        let children: u32 = children.parse().expect("a number");
        // An orphan ends too, and process 1 waits for both.
        let ends = if *how == "orphan" { 2 } else { 1 };
        let says = format!("processes that ended as they should: {}\n", children * ends);
        let (parent, said) = Parent::says(machine, "ends", args);
        assert_eq!(said, says);
        parent
    }
    /// `thread_ends` with these arguments: how its threads end, and how many there are. It says what it has counted.
    fn of_threads(machine: &Machine, args: &'static [&'static str; 2]) -> (Parent, String) {
        Parent::says(machine, "thread_ends", args)
    }
    /// This program, which brings itself, once it has said its line.
    fn says(
        machine: &Machine,
        program: &'static str,
        args: &'static [&'static str],
    ) -> (Parent, String) {
        let brings: &'static [&'static str] = Box::leak(Box::new([program]));
        let case = Case {
            args,
            brings,
            ..Case::plain(program)
        };
        Parent::starts(machine, launch_case(&case))
    }
    /// The same for a program that is launched in this way.
    fn starts(machine: &Machine, launch: LaunchSpec) -> (Parent, String) {
        let launch = LaunchSpec {
            stdout: Stdio::Piped,
            stderr: Stdio::Piped,
            ..launch
        };
        let mut running = machine.run(launch).expect("a launch");
        let out = running.take_stdout().expect("a pipe");
        let mut said = String::new();
        let mut out = BufReader::new(out);
        out.read_line(&mut said).expect("it says so");
        // It ends then, and the next line has the reason.
        if said.starts_with("this program can't go on") {
            out.read_to_string(&mut said).expect("it says why");
        }
        // Its output has ended without a word, so it's over, or the whole machine is. Then that has the reason.
        assert!(!said.is_empty(), "it says nothing: {:?}", running.wait());
        let fills = running.take_stderr().expect("a pipe");
        (Parent { running, fills }, said)
    }
    fn ends(mut self) {
        let rest = self.fills.read_to_end(&mut Vec::new()).expect("a pipe");
        let end = self.running.wait().expect("it ends");
        assert_eq!((end.how, end.code, rest), (How::Exited, 0, 256 << 10))
    }
}
/// A way to end, for no children, for some, and for twice as many.
type Way = [[&'static str; 2]; 3];
/// For the children of a `fork`.
const WAYS: [Way; 4] = [
    [["exit", "0"], ["exit", "1000"], ["exit", "2000"]],
    [["orphan", "0"], ["orphan", "1000"], ["orphan", "2000"]],
    [["exec", "0"], ["exec", "1000"], ["exec", "2000"]],
    [["kill", "0"], ["kill", "1000"], ["kill", "2000"]],
];
/// For those of a `clone`, which have their parent's memory, or for which it waits.
const WAYS_OF_A_CLONE: [Way; 5] = [
    [
        ["beside-exit", "0"],
        ["beside-exit", "1000"],
        ["beside-exit", "2000"],
    ],
    [
        ["beside-exec", "0"],
        ["beside-exec", "1000"],
        ["beside-exec", "2000"],
    ],
    [
        ["refused-exit", "0"],
        ["refused-exit", "1000"],
        ["refused-exit", "2000"],
    ],
    [
        ["waits-exit", "0"],
        ["waits-exit", "1000"],
        ["waits-exit", "2000"],
    ],
    [
        ["waits-exec", "0"],
        ["waits-exec", "1000"],
        ["waits-exec", "2000"],
    ],
];
/// Not a frame, not a stack, and no piece of the heap: neither a number that is taken, nor a place in a row, nor an open file. A
/// process that has had 2,000 children has as much as one that has never had any.
///
/// `ends` opens and closes a pipe once before it counts, because `kill` opens a pipe for every second child and closed low
/// descriptor places stay in the table until `execve` or exit. Doing it once up front puts every way to end — with 0, 1,000, or
/// 2,000 children — in the same starting state so the counts stay exact.
///
/// All of that is counted while the parents live. Once one has ended, whatever a child had left with it would have gone too,
/// and nobody would see it.
///
/// The ways of a `clone` have a test of their own, and so a limit of their own. All nine together came near one on a slow arm64 machine.
#[test]
fn nothing_is_left_after_two_thousand_children() {
    nothing_is_left_after(&WAYS)
}
/// The same for the children of a `clone`.
#[test]
fn nothing_is_left_after_two_thousand_clones() {
    nothing_is_left_after(&WAYS_OF_A_CLONE)
}
fn nothing_is_left_after(ways: &'static [Way]) {
    alone(|| {
        for (cpus, way) in [1, 4]
            .into_iter()
            .flat_map(|cpus| ways.iter().map(move |way| (cpus, way)))
        {
            let machine = machine(cpus, 64 << 20);
            let mut before = in_use(&machine);
            let mut parents = Vec::new();
            let mut childless = None;
            for parent @ [how, children] in way {
                parents.push(Parent::of(&machine, parent));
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
                eprintln!("{parent:?} on {cpus} CPUs: {its:?}");
                assert_eq!(its.stacks, 1, "a process has one stack");
                assert_eq!(
                    its,
                    *childless.get_or_insert(its),
                    "what a process has after {children} children, on {cpus} CPUs ({how}), and what one has without any"
                );
                before = now
            }
            parents.into_iter().for_each(Parent::ends);
            stop(machine);
        }
    })
}
/// Threads that end in each way leave nothing behind: `docs/design/SLICE4.md`, section 7. Each way has a test of its own, and so a limit
/// of its own. A pull request takes two thousand threads, and each night ten thousand.
///
/// `return` and `clone3` are one process that makes threads and ends them again and again. The others are many processes with five threads each, which
/// are in all kinds of places when the end comes: `programs/thread_ends.rs`.
mod threads_leave_nothing {
    use super::*;

    /// The slowest way takes less than a tenth of these on KVM. Our own arm64 CPU has three times as long, and may need eight times as
    /// long as KVM.
    const LIMIT: HangLimit = HangLimit::secs(120);
    const LIMIT_AT_NIGHT: HangLimit = HangLimit::secs(900);

    /// What a pull request takes, and what each night does.
    fn two_thousand(how: &'static str) {
        alone_for(LIMIT, move || after(how, 1_000, 2_000))
    }
    fn ten_thousand(how: &'static str) {
        alone_for(LIMIT_AT_NIGHT, move || after(how, 5_000, 10_000))
    }

    #[test]
    fn two_thousand_return() {
        two_thousand("return")
    }
    #[test]
    fn two_thousand_clone3() {
        two_thousand("clone3")
    }
    #[test]
    fn two_thousand_exit() {
        two_thousand("exit")
    }
    #[test]
    fn two_thousand_exit_group() {
        two_thousand("exit_group")
    }
    #[test]
    fn two_thousand_are_killed() {
        two_thousand("kill")
    }
    #[test]
    fn two_thousand_execve() {
        two_thousand("execve")
    }
    #[test]
    fn two_thousand_execve_other() {
        two_thousand("execve_other")
    }
    #[test]
    fn two_thousand_robust() {
        two_thousand("robust")
    }
    #[test]
    fn two_thousand_rseq() {
        two_thousand("rseq")
    }
    /// No mistake: it is the short one with more threads.
    #[test]
    #[ignore = "it takes long, so it runs each night"]
    fn ten_thousand_return() {
        ten_thousand("return")
    }
    /// No mistake: it is the short one with more threads.
    #[test]
    #[ignore = "it takes long, so it runs each night"]
    fn ten_thousand_clone3() {
        ten_thousand("clone3")
    }
    /// No mistake: it is the short one with more threads.
    #[test]
    #[ignore = "it takes long, so it runs each night"]
    fn ten_thousand_exit() {
        ten_thousand("exit")
    }
    /// No mistake: it is the short one with more threads.
    #[test]
    #[ignore = "it takes long, so it runs each night"]
    fn ten_thousand_exit_group() {
        ten_thousand("exit_group")
    }
    /// No mistake: it is the short one with more threads.
    #[test]
    #[ignore = "it takes long, so it runs each night"]
    fn ten_thousand_are_killed() {
        ten_thousand("kill")
    }
    /// No mistake: it is the short one with more threads.
    #[test]
    #[ignore = "it takes long, so it runs each night"]
    fn ten_thousand_execve() {
        ten_thousand("execve")
    }
    /// No mistake: it is the short one with more threads.
    #[test]
    #[ignore = "it takes long, so it runs each night"]
    fn ten_thousand_execve_other() {
        ten_thousand("execve_other")
    }
    /// No mistake: it is the short one with more threads.
    #[test]
    #[ignore = "it takes long, so it runs each night"]
    fn ten_thousand_robust() {
        ten_thousand("robust")
    }
    /// No mistake: it is the short one with more threads.
    #[test]
    #[ignore = "it takes long, so it runs each night"]
    fn ten_thousand_rseq() {
        ten_thousand("rseq")
    }

    /// What a process of `thread_ends` has in the kernel after so many threads have ended in this way, while it still lives. After
    /// half of them it has as much as after all. Not a frame, not a stack, and no piece of the heap: neither a number that is taken,
    /// nor a place in a row, nor an open file.
    ///
    /// One with no threads may have less, because something is made when it is needed first, and then it stays: the test says what.
    fn after(how: &'static str, half: u32, all: u32) {
        for cpus in [1, 4] {
            let machine = machine(cpus, 64 << 20);
            let mut before = in_use(&machine);
            let mut parents = Vec::new();
            let had = [0, half, all].map(|threads| {
                let args = Box::leak(Box::new([how, &*threads.to_string().leak()]));
                let (parent, said) = Parent::of_threads(&machine, args);
                let want = format!("threads that ended as they should: {threads}\n");
                assert_eq!(said, want, "{how} on {cpus} CPUs");
                parents.push(parent);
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
                eprintln!("{how} {threads} on {cpus} CPUs: {its:?}");
                assert_eq!(its.stacks, 1, "a process has one stack");
                before = now;
                its
            });
            let [none, after_half, after_all] = had;
            if none != after_half {
                eprintln!(
                    "{how} on {cpus} CPUs: a process without threads has {none:?}, and one after {half} has {after_half:?}"
                )
            }
            assert_eq!(
                after_half, after_all,
                "what a process has after {half} threads, and after {all}, on {cpus} CPUs ({how})"
            );
            parents.into_iter().for_each(Parent::ends);
            stop(machine);
        }
    }
}

/// Files that come and go leave nothing behind: not a frame, and no piece of the heap. A piece is a name, its record, a file, a folder or what the
/// tree has counted for one. And `statfs` says the same as before, with a limit and without one:
/// `programs/files_left.rs` looks itself, and says what each kind does.
///
/// Each kind runs once before anything is compared. So a program after no round has as much as one after a thousand, and after two thousand. The
/// kernel is asked while the program lives, and its tree with it: once that has gone, nobody would see what has stayed in there.
#[test]
fn nothing_is_left_after_two_thousand_rounds_with_files() {
    alone(|| {
        let mut early = SLICES.iter().flat_map(|early| early.run(host()));
        let case = early.find(|case| case.name == "files_left");
        let case = case.expect("it runs already");
        for cpus in [1, 4] {
            let machine = machine(cpus, 64 << 20);
            for limits in [Limits::AsInItsFacts, Limits::Nowhere] {
                for kind in ["names", "nameless", "killed"] {
                    let had = ["0", "1000", "2000"].map(|rounds| {
                        let before = in_use(&machine);
                        let launch = launch_case_with(case, &[kind, rounds], limits);
                        let (parent, said) = Parent::starts(&machine, launch);
                        let want = format!("rounds after which the tree says the same: {rounds}\n");
                        assert_eq!(said, want, "{kind} on {cpus} CPUs, limits: {limits:?}");
                        let now = in_use(&machine);
                        parent.ends();
                        (now, before)
                    });
                    eprintln!("{kind} on {cpus} CPUs, limits: {limits:?}: {had:?}");
                    let [first, .., last] = had.map(|(_, before)| before);
                    assert_eq!(
                        first, last,
                        "two containers have gone, and their files with them: {kind} on {cpus} CPUs"
                    );
                    let [none, half, all] = had.map(|(now, _)| now);
                    assert_eq!(
                        half, all,
                        "what is in use after 1,000 rounds of {kind}, and after 2,000, on {cpus} CPUs"
                    );
                    assert_eq!(
                        none, half,
                        "after none, and after 1,000: {kind} on {cpus} CPUs"
                    )
                }
            }
            stop(machine);
        }
    })
}

/// A container ends beside another one that goes on, and the kernel has exactly as much in use as before it came.
///
/// Container B is `thread_ends sleeps`: a futex sleeper, a reader of the input, and process 1 that waits for both. Nobody computes and
/// nobody waits for a time, so B does nothing until its input ends, and whatever has changed is A's. A program that waits for a time
/// won't do: the kernel is idle meanwhile, then that one goes on, and gives back memory of its own.
///
/// Container A is the same program or `waits`, and it ends by itself or is killed. Both have their threads at the same addresses as B, and
/// each wakes somebody at the address where B's sleeper is, `waits` although nobody of its own is there. So B says at its end that each
/// of its threads has heard one wake, and that it was the right one.
#[test]
fn another_container_ends_and_leaves_nothing() {
    alone(|| {
        for cpus in [1, 2, 4] {
            let machine = machine(cpus, 64 << 20);
            let (mut b, mut says) = waits_for_its_input(&machine, "sleeps");
            let before = in_use(&machine);
            for (how, is_killed) in [
                ("waits", false),
                ("sleeps", false),
                ("waits", true),
                ("sleeps", true),
            ] {
                let (a, input) = reads_much(&machine, how);
                let want = if is_killed {
                    a.kill(ANSWERS.time()).expect("the kernel answers");
                    How::Killed
                } else {
                    drop(input);
                    How::Exited
                };
                assert_eq!(a.wait().expect("it runs").how, want);
                assert_eq!(
                    in_use(&machine),
                    before,
                    "what is in use after a container beside another one, and before it, on {cpus} CPUs ({how}, killed: {is_killed})"
                );
            }
            drop(b.take_stdin());
            let mut said = String::new();
            says.read_line(&mut said).expect("a pipe");
            assert_eq!(
                said, "threads that heard their wake: 3\n",
                "container B, on {cpus} CPUs"
            );
            let end = b.wait().expect("it runs");
            assert_eq!((end.how, end.code), (How::Exited, 7));
            stop(machine);
        }
    })
}
/// `thread_ends` in this way. It ends when its input does.
fn until_its_input_ends(how: &'static str) -> LaunchSpec {
    let case = Case {
        args: Box::leak(Box::new([how, "0"])),
        brings: &["thread_ends"],
        ..Case::plain("thread_ends")
    };
    LaunchSpec {
        stdin: Stdin::Piped,
        ..launch_case(&case)
    }
}
/// The same as container A, once all of its threads are there. That shows at its input: nobody reads before all are there, and this is far
/// more than there is room for on the way.
///
/// It has no pipe for its output. The host closes such a pipe on a thread of its own, and hears of the end before that. So the kernel
/// could still have a stream of a program that is over, and whoever counts then would find that.
fn reads_much(machine: &Machine, how: &'static str) -> (Running, PipeWriter) {
    let mut a = machine.run(until_its_input_ends(how)).expect("a launch");
    let mut input = a.take_stdin().expect("a pipe");
    input.write_all(&[0; 256 << 10]).expect("it reads");
    (a, input)
}
/// A program becomes itself again and again, and each time a hundred other threads begin, end, compute and sleep:
/// `programs/execve_crowd.rs`. After half of these times its process has as much in the kernel as after all, while it still lives.
///
/// Such a machine has room for two crowds and little more. So what stayed of each until the process ends would fill it, too.
fn nothing_is_left_of_a_crowd(limit: HangLimit, cpus: &'static [u32], half: u32, all: u32) {
    alone_for(limit, move || {
        for &cpus in cpus {
            let machine = machine(cpus, 24 << 20);
            let mut before = in_use(&machine);
            let mut parents = Vec::new();
            let had = [half, all].map(|times| {
                let args = vec![&*times.to_string().leak()].leak();
                let since = Instant::now();
                let (parent, said) = Parent::says(&machine, "execve_crowd", args);
                eprintln!("{times} times on {cpus} CPUs: {:?}", since.elapsed());
                assert_eq!(
                    said,
                    format!("programs that came one after the other: {times}\n"),
                    "what it said after {times} times beside a crowd, on {cpus} CPUs"
                );
                parents.push(parent);
                let now = in_use(&machine);
                let more = |now: u64, before: u64| {
                    let more = now.checked_sub(before);
                    more.expect("a process more, and less is in use")
                };
                let its = Out {
                    frames: more(now.frames, before.frames),
                    pieces: more(now.pieces, before.pieces),
                    stacks: more(now.stacks, before.stacks),
                };
                before = now;
                its
            });
            assert_eq!(had[0].stacks, 1, "a process has one stack");
            assert_eq!(
                had[0], had[1],
                "what a process has after {half} times beside a crowd, and after {all}, on {cpus} CPUs"
            );
            parents.into_iter().for_each(Parent::ends);
            stop(machine);
        }
    })
}
#[test]
fn nothing_is_left_of_a_crowd_beside_an_exec() {
    nothing_is_left_of_a_crowd(LIMIT, &[1, 4], 100, 200)
}
/// The whole one: `docs/design/SLICE4.md`, 4.9.
#[test]
#[ignore = "it takes many minutes, so it's for the night"]
fn a_hundred_thousand_execs_beside_a_crowd() {
    nothing_is_left_of_a_crowd(HangLimit::secs(3 * 60 * 60), &[4], 1_000, 100_000)
}
/// The same as container B, once it has said that all of its threads are there.
fn waits_for_its_input(machine: &Machine, how: &'static str) -> (Running, BufReader<PipeReader>) {
    let launch = LaunchSpec {
        stdout: Stdio::Piped,
        ..until_its_input_ends(how)
    };
    let mut running = machine.run(launch).expect("a launch");
    let mut says = BufReader::new(running.take_stdout().expect("a pipe"));
    let mut said = String::new();
    says.read_line(&mut said).expect("a pipe");
    assert!(said.starts_with("all are there: "), "{said:?}");
    (running, says)
}
/// Kernel memory comes back after a program has ended. One program after the other takes all that its machine has, once with
/// children alone and once with as many pipes as it may have too, and the host kills it. Each time as many frames are free again
/// as before, but for the few that the kernel keeps for whoever comes next. Then there is room for a program that
/// needs nearly all of the memory.
#[test]
fn kernel_memory_comes_back() {
    /// `touches` has 100 MiB of its own, and the kernel has 16 for itself from the start.
    const MEMORY: u64 = 128 << 20;
    // The heap keeps 4 pages of each of its 7 sizes, and a stack has 4 frames.
    const HEAP: u64 = 7 * 4;
    const STACKS: u64 = 15 * 4;
    // A page table is for 64 stacks. Beside its stack, a child has at least four frames, so there are never more than
    // 4,096 at once.
    const TABLES: u64 = 64;
    // The host may not have answered yet that the last output is closed. It has up to 16 pages, and a few pieces of the heap.
    const OUTPUT: u64 = 24;
    // The second program finds what the first one left. The first may have left none of the heap's pages, and 8 stacks. The
    // second has fewer children, because each has its pipes too, so it needs no new page table.
    const MORE: u64 = HEAP + 7 * 4 + OUTPUT;
    alone(|| {
        for cpus in [1, 2] {
            let machine = machine(cpus, MEMORY);
            let before = count(&machine);
            let mut first = None;
            for pipes in ["0", "1000"] {
                let launch = LaunchSpec {
                    stdout: Stdio::Piped,
                    ..launch(programs::named("takes"), &[pipes])
                };
                let mut running = machine.run(launch).expect("a launch");
                let mut said = [0; 6];
                let mut out = running.take_stdout().expect("a pipe");
                if let Err(why) = out.read_exact(&mut said) {
                    let end = running.wait().expect("it ends");
                    let count = count(&machine);
                    panic!("{why:?}: {pipes} pipes on {cpus} CPUs: {end:?} {count:?}")
                }
                assert_eq!(&said, b"taken\n");
                running.kill(ANSWERS.time()).expect("it is still there");
                assert_eq!(running.wait().expect("it ends").how, How::Killed);
                let after = count(&machine);
                let missing = before.free.saturating_sub(after.free);
                eprintln!("{pipes} pipes on {cpus} CPUs: {before:?}, then {after:?}");
                assert_eq!(after.out.stacks, before.out.stacks, "stacks are out");
                assert!(
                    missing <= HEAP + STACKS + TABLES + OUTPUT,
                    "{missing} frames didn't come back after {pipes} pipes on {cpus} CPUs"
                );
                let more = missing.saturating_sub(*first.get_or_insert(missing));
                assert!(
                    more <= MORE,
                    "the second program on {cpus} CPUs cost {more} frames more than the first"
                );
            }
            let large = machine.run(launch(programs::named("touches"), &[]));
            let large = large.expect("a launch").wait_with_output();
            let end = large.expect("it runs").end;
            assert_eq!((end.how, end.code), (How::Exited, 0), "the large one");
            // Or the programs before it took little.
            let stacks = stop(machine).kernel[Count::StackOut as usize];
            assert!(stacks > 500, "only {stacks} stacks were ever out");
        }
    })
}
/// Both write to their stack after it, and one of them sends a byte.
const ONE_FORK: Shared = Shared {
    copied: [1, 2],
    rights_back: 0,
    after_an_end: 0,
    both_write: 1,
};
/// So many flushes are for these rights that come back.
const fn told(rights: i64) -> i64 {
    if rounds::TELLS_OF_A_RIGHT { rights } else { 0 }
}
/// So many rounds of `costs`.
const ROUNDS: u64 = 100;
/// What some rounds cost.
struct Rounds {
    /// So many.
    rounds: i64,
    /// All that a machine has done for so many, from its boot to its end.
    some: Counts,
    /// The same for twice as many. What is more in here than in `some` is what the rounds cost, and not what happens only once.
    whole: Counts,
    /// What the clock may change.
    cuts: Cuts,
}
/// So often is a CPU given to a thread, whatever `costs` does. That's three times for the kernel's first thread, which begins, hears
/// `Launch`, and hears `Stop`, once for the one that picks who ends when memory runs out, which begins and then only waits, and once for the
/// program, which begins. Nobody else has a turn, but for
/// [the thread below](TURNS_FOR_THE_RESTS), and there are no other commands.
const TURNS_OF_A_LAUNCH: i64 = 5;
/// And so often to the kernel's thread for the `Rests` (`shown.rs`): once as the machine begins, and once as it stops, so that the thread can end.
/// It has nothing to do with a launch, and between those two it sleeps, unless somebody has left it something.
const TURNS_FOR_THE_RESTS: i64 = 2;
impl Rounds {
    /// `shared` says what so many rounds have to copy, how many rights come back, and at how many pages two writers may meet: see [`Work`].
    ///
    /// The program first looks at the byte that it sends after its first fork, and that byte is in a page of the image, near its
    /// code. So the list with the code gets one page more while both processes have it, and whoever sends that byte needs a list of
    /// its own. That happens once, however many rounds there are.
    fn of(
        cpus: u32,
        what: &str,
        pages: &[u64],
        cuts: Cuts,
        shared: impl Fn(u64) -> Shared,
    ) -> Rounds {
        Self::so_many(ROUNDS, cpus, what, pages, cuts, shared)
    }
    /// The same, for what takes long.
    fn so_many(
        rounds: u64,
        cpus: u32,
        what: &str,
        pages: &[u64],
        cuts: Cuts,
        shared: impl Fn(u64) -> Shared,
    ) -> Rounds {
        let args = |rounds: u64| {
            let numbers = iter::once(&rounds).chain(pages).map(u64::to_string);
            iter::once(what.to_owned()).chain(numbers).collect()
        };
        Self::by("costs", rounds, cpus, args, cuts, |rounds, counts| {
            without_who_was_first(counts, cpus, shared(rounds))
        })
    }
    /// The same for another program, with what it's told for so many rounds.
    fn by(
        program: &str,
        rounds: u64,
        cpus: u32,
        args: impl Fn(u64) -> Vec<String>,
        cuts: Cuts,
        fair: impl Fn(u64, &Counts) -> Counts,
    ) -> Rounds {
        let starts = |rounds: u64| {
            let args = args(rounds);
            let args: Vec<_> = args.iter().map(String::as_str).collect();
            launch(programs::named(program), &args)
        };
        Self::started_so(starts, rounds, cpus, cuts, fair)
    }
    /// The same for whatever starts so.
    fn started_so(
        starts: impl Fn(u64) -> LaunchSpec,
        rounds: u64,
        cpus: u32,
        cuts: Cuts,
        fair: impl Fn(u64, &Counts) -> Counts,
    ) -> Rounds {
        let [some, twice] = [rounds, 2 * rounds].map(|rounds| {
            let machine = machine(cpus, 64 << 20);
            let running = machine.run(starts(rounds));
            let output = running.expect("a launch").wait_with_output();
            let output = output.expect("it runs");
            assert_eq!(status(output.end), RecordStatus::Exited(0), "{output:?}");
            fair(rounds, &stop(machine))
        });
        Rounds {
            rounds: rounds as i64,
            some,
            whole: twice,
            cuts,
        }
    }
    /// Each round has cost this. If not, this says so for every number that isn't right. What the clock may change here is in
    /// [`rounds`], and nothing if nobody was cut.
    #[track_caller]
    fn each_cost(&self, name: &str, want: &[(Count, i64)]) {
        let wrong = want.iter().filter_map(|&(what, want)| {
            let did = [&self.some, &self.whole].map(|counts| Did::of(&counts.kernel, what));
            let each = cut_of(self.cuts, what).each_did(self.rounds, did, want);
            let (each, cuts) = (each.err()?, did.map(|did| did.cuts));
            Some(format!(
                "\n{what:?}: {each} in each round, and not {want}, with {cuts:?} cuts"
            ))
        });
        Self::nothing_is(
            wrong.collect(),
            &format!("{} rounds of {name}", self.rounds),
        )
    }
    /// The same for what no machine does outside of its rounds. So each has to have done exactly that over its whole life.
    #[track_caller]
    fn each_cost_in_all(&self, name: &str, want: &[(Count, i64)]) {
        let nothing = Counts {
            kernel: [0; Count::ALL],
            ..self.some.clone()
        };
        for (rounds, whole) in [(self.rounds, &self.some), (2 * self.rounds, &self.whole)] {
            let one = Rounds {
                rounds,
                some: nothing.clone(),
                whole: whole.clone(),
                cuts: self.cuts,
            };
            one.each_cost(name, want)
        }
    }
    /// So many turns are enough for each round, and so many more for all that `costs` does only once. It's for more than one CPU,
    /// where the number depends on who is faster.
    ///
    /// One machine has to keep to this, over its whole life. Two can't be compared here: if one needs the most for each round,
    /// and the shorter one the least, they are further apart than the most for so many rounds, and neither did too much (#4950).
    ///
    /// **What this can't notice:** a fork takes at most 5 turns. It may take only 1, if its byte is there before the child looks, and the
    /// child has ended before its parent waits. So up to 4 turns too many for each fork may look like somebody who was faster, and
    /// only the fifth always shows. A byte there and back takes 6 at most, and none if each side always comes a little later than
    /// the other. So there it's the seventh. Usually both take about 2. On one CPU the number is exact, and there a single turn too
    /// many shows, for both.
    #[track_caller]
    fn cost_at_most(&self, name: &str, once: i64, most: i64) {
        let once = TURNS_OF_A_LAUNCH + TURNS_FOR_THE_RESTS + once;
        self.did_at_most(name, &[Count::Switch, Count::Wake], once, most)
    }
    /// The machine has done each of these so often at most in each round, and so much more outside of them. A cut may cost more, and a CPU is
    /// only woken for a thread that gets one. So wakes have as much room as switches.
    #[track_caller]
    fn did_at_most(&self, name: &str, each: &[Count], once: i64, most: i64) {
        let rounds = 2 * self.rounds;
        let most_of_all = rounds * most + once;
        let wrong = each.iter().filter_map(|&what| {
            let Did { times: did, cuts } = Did::of(&self.whole.kernel, what);
            let changes = if matches!(what, Count::Wake) { Count::Switch } else { what };
            let for_cuts = cut_of(self.cuts, changes).allows(cuts);
            eprintln!("{rounds} rounds of {name}: {did} times {what:?}, and at most {most_of_all}, and {for_cuts} for {cuts} cuts");
            (did > most_of_all + for_cuts).then(|| {
                format!("\n{what:?}: {did} in the machine's whole life, and {most_of_all} are the most: {most} in each round, and {for_cuts} for {cuts} cuts")
            })
        });
        Self::nothing_is(wrong.collect(), &format!("{rounds} rounds of {name}"))
    }
    #[track_caller]
    fn nothing_is(wrong: String, rounds: &str) {
        assert!(
            wrong.is_empty(),
            "{rounds} don't cost what is written down, here and in SLICE2.md, 2.10, or SLICE4.md, 4.16:{wrong}"
        )
    }
    /// Whether they are exact depends on how many CPUs there are.
    ///
    /// On one CPU they are, unless the clock cuts a thread: [`rounds`] says what that may change. Nothing else interrupts these programs.
    /// The host only interrupts a CPU for a reply from another thread. Here each reply comes on the CPU's own thread, while it calls the
    /// host (`Link::ring`), and a round never does. Whoever moves those answers to another thread makes these numbers depend on who is
    /// faster.
    #[track_caller]
    fn on(&self, cpus: u32, name: &str, turns: Turns) {
        self.each_cost(name, &NEVER);
        if cpus == 1 {
            let alone = [
                (Count::Doorbell, 0),
                (Count::Switch, turns.alone),
                (Count::Wake, 0),
            ];
            self.each_cost(name, &alone)
        } else {
            self.cost_at_most(name, turns.once, turns.most)
        }
    }
}
/// What nobody has to do for any program that only needs the kernel.
///
/// How often a CPU calls the host is exactly 0 on one CPU only. As a program starts and ends, two requests may go together, and on
/// two CPUs that depends on who is faster. There [`tells_nobody_twice`] has the limit: a call needs a request, and no round makes
/// one.
const NEVER: [(Count, i64); 4] = [
    (Count::UnknownCall, 0),
    (Count::FrameUnused, 0),
    (Count::Request, 0),
    (Count::Reply, 0),
];
/// So often can two CPUs make somebody sleep for one byte through an empty pipe. The writer waits if the reader is just looking. The
/// reader waits for the byte, and is woken before the writer is quite done with the pipe, so it may wait for that too. Whether any
/// of the three happens depends on who is faster. On GitHub's machines 100 rounds there and back have taken 225 wakes, and
/// elsewhere 200.
const SLEEPS_FOR_A_BYTE: i64 = 3;
/// How often a CPU is given to one of the processes.
struct Turns {
    /// In each round, if there is one CPU. Nobody has to wake it.
    alone: i64,
    /// At most in each round, if there are two. As many times at most is one of them woken for that.
    most: i64,
    /// At most outside of the rounds, beside those of every launch.
    once: i64,
}
/// How many page tables are on the way to a page, below the first one.
const TABLES: i64 = 3;

/// What one fork costs, with its child's whole life. No number here comes from a run: each is what the kernel can't do without.
///
/// `costs` has three parts, on both CPUs: what it only reads, its code, and its memory, which is zeros at first. All of them are
/// near each other, the code is one page, and the stack is far away.
///
/// Pieces of the heap aren't here. A process has many, and which ones is nobody's business but its owner's.
#[test]
fn a_fork_costs_exactly_this() {
    let cost = |[parent, child, read, after]: [i64; 4]| {
        // Both write to their stack as soon as they go on. Whoever is first gets a copy, and the other one keeps the page.
        let copies = 1 + parent + child;
        // A new space has its first table. The lists of its pages are its parent's too, one for each 2 MiB in which that has touched
        // a page. All parts of the program are in one, and the stack is in another. Whoever writes there first, while both have the
        // list, needs one of its own.
        let space = 1;
        let lists = 1 + i64::from(parent + child > 0);
        // The child's tables are empty. So they come with the first page that it touches near its code, and with its stack.
        let tables = 2 * TABLES;
        // The byte that the child waits for is in a page of the pipe.
        let byte = 1;
        let frames = space + lists + tables + byte + copies;
        // The parent's stack, and each page that it writes to: no entry of its own lets it write there any more.
        let parents = 1 + parent + after;
        // The child has no entry at all: its code, its stack, and each page that it writes to. The first one that it only reads
        // brings all others of its memory that are there.
        let childs = 1 + 1 + child + read.min(1);
        [
            // `clone`, the parent's `write` and `wait4`, the child's `read` and `exit_group`.
            (Count::Call, 5),
            (Count::Fault, parents + childs),
            // All the parent's entries at once, as it forks. And then each that lets it write again, if it's for another page now: the old
            // one has to go from every CPU before. The child has none that could go.
            (Count::Flush, 1 + 1 + parent + told(after)),
            // A page that the parent writes to after the child has gone is its alone, so nobody copies it. Only its right comes back.
            (Count::RightBack, after),
            (Count::PageCopied, copies),
            (Count::ListCopied, lists),
            (Count::FrameOut, frames),
            (Count::FrameBack, frames),
            (Count::StackOut, 1),
            (Count::StackBack, 1),
            // The byte into the pipe, the byte out of it, and how the child ended.
            (Count::Copy, 3),
        ]
    };
    // On one CPU the parent sleeps until its child has ended, and the child finds its byte there already. On two, a CPU switches to
    // a thread that is new or has slept, and at most one is woken for that: for the child, for one byte, and for the child's end.
    const TURNS: Turns = Turns {
        alone: 2,
        most: 2 + SLEEPS_FOR_A_BYTE,
        once: 0,
    };
    alone(move || {
        for cpus in [1, 2] {
            for pages in [
                [0; 4],
                [1, 0, 0, 0],
                [0, 1, 0, 0],
                [0, 0, 1, 0],
                [0, 0, 0, 1],
                [8, 7, 5, 6],
            ] {
                let name = format!("fork {pages:?} on {cpus} CPUs");
                let [parent, child, _, after] = pages;
                let rounds = Rounds::of(cpus, "fork", &pages, rounds::OF_A_FORK, |rounds| {
                    // If nobody writes near the code, only the page with the byte needs that list: see [`Rounds::of`].
                    let lists = match parent + child {
                        0 => rounds + 1,
                        _ => 2 * rounds,
                    };
                    Shared {
                        copied: [rounds * (1 + parent + child), lists],
                        rights_back: rounds * after,
                        after_an_end: after,
                        both_write: rounds,
                    }
                });
                rounds.each_cost(&name, &cost(pages.map(|n| n as i64)));
                rounds.on(cpus, &name, TURNS)
            }
        }
    })
}
/// A hundred threads that all start a program at the same moment, each in a child that has its parent's memory for so long. Nothing is
/// left of any of them once they have ended, or the machine doesn't stop, and nobody has asked for anything that isn't there.
#[test]
fn nothing_is_left_of_a_hundred_who_start_programs() {
    alone(|| {
        for cpus in [1, 2, 4] {
            let machine = machine(cpus, 64 << 20);
            let (_, case, linux) = early("spawns");
            does_as(&linux, &machine, case, &[], || ());
            let unknown = stop(machine).kernel[Count::UnknownCall as usize];
            assert_eq!(unknown, 0, "calls that nobody has written")
        }
    })
}
/// What a child costs that its parent lends its memory to, with the child's whole life. As above, no number comes from a run.
///
/// Nothing here depends on how much memory the parent has: that is what `vfork` is for.
#[test]
fn a_vfork_costs_exactly_this() {
    let cost = |records: i64| {
        [
            // `clone` and `wait4`, and the child's `exit_group`.
            (Count::Call, 3),
            // Both are in one memory, and all that they touch is there. So nobody takes a page, changes an entry or copies anything.
            (Count::Fault, 0),
            (Count::Flush, 0),
            (Count::PageCopied, 0),
            (Count::ListCopied, 0),
            (Count::FrameOut, 0),
            (Count::FrameBack, 0),
            // The child is a thread of the kernel's like any other.
            (Count::StackOut, 1),
            (Count::StackBack, 1),
            // How the child ended, and the record that says what it is to be.
            (Count::Copy, 1 + records),
        ]
    };
    // The parent sleeps until its child has given the memory back. On one CPU the child has ended by the time the parent goes on.
    // On two, the parent may be there before the child has ended, and sleeps for that too.
    const TURNS: Turns = Turns {
        alone: 2,
        most: 3,
        once: 0,
    };
    alone(move || {
        for cpus in [1, 2] {
            for (what, records) in [("vfork", 0), ("clone3", 1)] {
                let name = format!("{what} on {cpus} CPUs");
                let rounds = Rounds::of(cpus, what, &[], rounds::OF_A_VFORK, |_| Shared {
                    // Both are in one memory, so no page has two owners.
                    copied: [0, 0],
                    rights_back: 0,
                    after_an_end: 0,
                    both_write: 0,
                });
                rounds.each_cost(&name, &cost(records));
                rounds.on(cpus, &name, TURNS)
            }
        }
    })
}
/// What a shell pays for `$(program)`: a pipe, a fork, an `execve`, a byte through the pipe, and the end of both. As above, no number comes
/// from a run. `tests/images/closing.rs` has the same for programs of Debian, and those need an image from a registry.
///
/// The program is `costs` itself. Its code is one page, its words are another one, and both are pages of the image. So are the 2 MiB in which
/// they are, and its stack is elsewhere.
#[test]
fn a_start_costs_exactly_this() {
    // The child reads one page before its `execve` that its parent never does: the word that the new program gets. So it needs a list of
    // its own for the pages near the code, and another one for its stack, as after any fork.
    let copies = 1;
    let lists = 2;
    let tables = 2 * TABLES;
    let byte = 1;
    let a_fork = 1 + lists + tables + byte + copies;
    // The new program's space, its lists and its tables. The one page that it writes to is its stack, and its strings are in there too.
    let a_program = 1 + lists + tables + 1;
    let frames = a_fork + a_program;
    let cost = [
        // The parent's `pipe2`, `clone`, two of `close`, two of `read`, and `wait4`. The child's `dup3`, `execve`, `write` and `exit_group`.
        (Count::Call, 7 + 4),
        // The parent's stack. The child's code and its stack, and then the new program's code. Its stack is there: the kernel has written
        // the strings to it. And whatever only the kernel reads for a program is no fault of the CPU's.
        (Count::Fault, 1 + 2 + 1),
        // As after any fork: all the parent's entries at once, and then the one for its stack. The new program is in a space that no CPU
        // has ever run in. So an `execve` has nothing to flush, however large the program is.
        (Count::Flush, 1 + 1),
        (Count::RightBack, 0),
        (Count::PageCopied, copies),
        (Count::ListCopied, lists),
        (Count::FrameOut, frames),
        (Count::FrameBack, frames),
        // An `execve` goes on with the stack that the kernel has for this thread.
        (Count::StackOut, 1),
        (Count::StackBack, 1),
    ];
    // On one CPU the parent sleeps for the byte, and by the time it goes on the child has ended.
    const TURNS: Turns = Turns {
        alone: 2,
        // As for a fork, and the parent also waits once for the end of the pipe. The child doesn't: whoever closes a pipe only says so,
        // and never waits until somebody has looked.
        most: 2 + SLEEPS_FOR_A_BYTE + 1,
        once: 0,
    };
    // Our own arm64 CPU takes 0.15 s for each.
    const STARTS: u64 = 25;
    alone(move || {
        for cpus in [1, 2] {
            let rounds = Rounds::so_many(STARTS, cpus, "exec", &[], rounds::OF_A_START, |rounds| {
                Shared {
                    copied: [rounds * copies as u64, rounds * lists as u64],
                    rights_back: 0,
                    after_an_end: 0,
                    both_write: rounds,
                }
            });
            let name = format!("exec on {cpus} CPUs");
            rounds.each_cost(&name, &cost);
            rounds.on(cpus, &name, TURNS);
            if cpus == 1 {
                let whole = rounds.whole.kernel;
                let alarms = whole[Count::Alarm as usize];
                let switches = whole[Count::Switch as usize];
                assert!(
                    alarms < switches,
                    "{name}: Alarm={alarms} should stay well below Switch={switches}"
                );
            }
        }
    })
}
/// What it costs to send a byte to another process and get it back. As above, no number comes from a run.
#[test]
fn a_pipe_costs_exactly_this() {
    let cost = [
        // Each of the two writes once and reads once.
        (Count::Call, 4),
        (Count::Copy, 4),
        // An empty pipe has no page. So each byte brings one, and whoever reads it gives it back.
        (Count::FrameOut, 2),
        (Count::FrameBack, 2),
        // All else has been there since the first round.
        (Count::Fault, 0),
        (Count::Flush, 0),
        (Count::RightBack, 0),
        (Count::PageCopied, 0),
        (Count::ListCopied, 0),
        (Count::StackOut, 0),
        (Count::StackBack, 0),
    ];
    // On one CPU whoever has sent the byte sleeps until it is back, and nobody has to wake the CPU.
    const TURNS: Turns = Turns {
        alone: 2,
        most: 2 * SLEEPS_FOR_A_BYTE,
        // The child begins, reads once more after the last byte and sleeps until the pipe is closed, and its parent waits for its end.
        once: 3,
    };
    alone(move || {
        for cpus in [1, 2] {
            // The one fork: both write to their stack after it, and one sends the first byte.
            let rounds = Rounds::of(cpus, "pipe", &[], rounds::OF_A_PIPE, |_| ONE_FORK);
            let name = format!("pipe on {cpus} CPUs");
            rounds.each_cost(&name, &cost);
            rounds.on(cpus, &name, TURNS);
            if cpus == 1 {
                let whole = rounds.whole.kernel;
                let alarms = whole[Count::Alarm as usize];
                let switches = whole[Count::Switch as usize];
                assert!(
                    alarms < switches,
                    "{name}: Alarm={alarms} should stay well below Switch={switches}"
                );
            }
        }
    })
}
/// What a program does with files in memory. The host hears of none of it, and each byte is copied once. As above, no number comes from a run.
///
/// **That a byte is copied once shows in two numbers.** One copy goes between the program and the kernel for the whole page. If its bytes went
/// through another page on their way, that would be one more frame. And nothing smaller than a page could take them all: that would be more copies.
///
/// What a look-up in an image costs is in `image_operations_work_counts`.
#[test]
fn a_file_in_memory_costs_exactly_this() {
    /// Calls, copies, frames that come and go, and faults.
    type Cost = [i64; 4];
    let kinds: [(&str, Cost); 10] = [
        // `openat`, which copies the path, and `close`.
        ("open", [2, 1, 0, 0]),
        // `unlinkat` copies it once more. An empty file has no page.
        ("make", [3, 2, 0, 0]),
        ("write", [1, 1, 0, 0]),
        // `pwrite64` brings the file's page. The second frame is the list for 2 MiB, and it goes with the cut, so nothing stays.
        ("grow", [2, 1, 2, 0]),
        ("read", [1, 1, 0, 0]),
        // Each of the two pages is copied once.
        ("across", [1, 2, 0, 0]),
        // `lseek`, and `getdents64` until it says that there is no more. Each name takes three copies: its head, its name and its zero go one by
        // one, and each byte once. `.` and `..` are names too. An image has the same rule: `image_operations_work_counts`.
        ("list", [3, 3 * 7, 0, 0]),
        ("long", [5, 3 * 102, 0, 0]),
        // Two paths, there and back.
        ("rename", [2, 4, 0, 0]),
        // `mmap` and `munmap`. The first byte that is read there asks for the page, and that's the file's own.
        ("touch", [2, 0, 0, 1]),
    ];
    alone(move || {
        let mut early = SLICES.iter().flat_map(|early| early.run(host()));
        let case = early.find(|case| case.name == "file_costs");
        let case = case.expect("it runs already");
        for cpus in [1, 2] {
            for (kind, [calls, copies, frames, faults]) in kinds {
                let starts = |rounds: u64| {
                    launch_case_with(case, &[kind, &rounds.to_string()], Limits::AsInItsFacts)
                };
                let rounds =
                    Rounds::started_so(starts, ROUNDS, cpus, &[], |_, counts| counts.clone());
                let name = format!("{kind} on {cpus} CPUs");
                // Nobody else is there, and it never waits.
                rounds.on(
                    cpus,
                    &name,
                    Turns {
                        alone: 0,
                        most: 0,
                        once: 0,
                    },
                );
                rounds.each_cost(
                    &name,
                    &[
                        (Count::WantedSoon, 0),
                        (Count::Call, calls),
                        (Count::Copy, copies),
                        (Count::FrameOut, frames),
                        (Count::FrameBack, frames),
                        (Count::Fault, faults),
                        (Count::PageCopied, 0),
                        (Count::ListCopied, 0),
                    ],
                )
            }
        }
    })
}
/// The same if the other process waits for its byte at an epoll set. One of what is in there has something, and nobody asks the others: with 10 and
/// with 1,000 it costs exactly the same.
#[test]
fn an_event_costs_exactly_this() {
    let cost = [
        // As for a pipe alone, and the other process also waits at the set: one more call, which copies one event out.
        (Count::Call, 5),
        (Count::Copy, 5),
        (Count::FrameOut, 2),
        (Count::FrameBack, 2),
        (Count::Fault, 0),
        (Count::Flush, 0),
        (Count::RightBack, 0),
        (Count::PageCopied, 0),
        (Count::ListCopied, 0),
        (Count::StackOut, 0),
        (Count::StackBack, 0),
    ];
    const TURNS: Turns = Turns {
        alone: 2,
        // Whoever is woken at the set may find that the writer isn't quite done with the pipe, as at the pipe itself.
        most: 2 * SLEEPS_FOR_A_BYTE,
        once: 3,
    };
    alone(move || {
        for (cpus, watched) in [(1, 10), (1, 1_000), (2, 10), (2, 1_000)] {
            let rounds = Rounds::of(cpus, "epoll", &[watched], rounds::OF_A_PIPE, |_| ONE_FORK);
            let name = format!("epoll with {watched} on {cpus} CPUs");
            rounds.each_cost(&name, &cost);
            rounds.on(cpus, &name, TURNS)
        }
    })
}
/// `sched_yield` lets another process go on if one is ready. Whatever the clock does (time slices on slow CPUs),
/// each round has exactly two voluntary yields (`Count::GaveWay`).
#[test]
fn a_yield_costs_exactly_this() {
    let cost = [
        // One each.
        (Count::Call, 2),
        // All else has been there since the first round.
        (Count::Copy, 0),
        (Count::Fault, 0),
        (Count::Flush, 0),
        (Count::RightBack, 0),
        (Count::FrameOut, 0),
        (Count::FrameBack, 0),
        (Count::StackOut, 0),
        (Count::StackBack, 0),
    ];
    alone(move || {
        for cpus in [1, 2] {
            // The one fork: both write to their stack after it, and one sends the first byte.
            let rounds = Rounds::of(cpus, "yield", &[], rounds::OF_A_YIELD, |_| ONE_FORK);
            let name = format!("yield on {cpus} CPUs");
            rounds.each_cost(&name, &cost);
            rounds.each_cost(&name, &NEVER[..4]);
            // Here the other one is always ready. With two, each may have a CPU, and nobody knows when.
            if cpus == 1 {
                rounds.each_cost(&name, &[(Count::Wake, 0)]);
                rounds.each_cost_in_all(&name, &[(Count::GaveWay, 2)]);
                let whole = rounds.whole.kernel;
                let alarms = whole[Count::Alarm as usize];
                let switches = whole[Count::Switch as usize];
                assert!(
                    alarms < switches,
                    "{ROUNDS} rounds of {name}: Alarm={alarms} should stay well below Switch={switches}"
                );
            }
        }
    })
}

/// What threads do again and again: `thread_costs`, whose argument is one text. `others` is for the parts that want to know how many other
/// threads there are.
fn of_threads(rounds: u64, cpus: u32, what: &str, others: Option<u32>, cuts: Cuts) -> Rounds {
    let args = |rounds: u64| {
        let numbers = [Some(rounds), others.map(u64::from)].into_iter().flatten();
        let words = iter::once(what.to_owned()).chain(numbers.map(|n| n.to_string()));
        vec![words.collect::<Vec<_>>().join(" ")]
    };
    // It has no children. So nobody copies a page because of another process, whoever is faster.
    Rounds::by("thread_costs", rounds, cpus, args, cuts, |_, counts| {
        counts.clone()
    })
}
/// Nothing that a kernel could do for these, and none does it: SLICE4.md, 4.16.
const NOTHING: [(Count, i64); 10] = [
    (Count::Fault, 0),
    (Count::Flush, 0),
    (Count::RightBack, 0),
    (Count::PageCopied, 0),
    (Count::ListCopied, 0),
    (Count::FrameOut, 0),
    (Count::FrameBack, 0),
    (Count::StackOut, 0),
    (Count::StackBack, 0),
    (Count::Copy, 0),
];
/// What a thread does without anybody who waits for it. No number comes from a run, here and below.
///
/// Nobody else wants the CPU either. So no machine sets an alarm, from its boot to its end, however long somebody computes.
#[test]
fn what_nobody_waits_for_costs_exactly_this() {
    alone(|| {
        for cpus in [1, 2] {
            for (what, calls, pieces) in [
                // Whoever finds the lock free takes it without the kernel.
                ("lock", 0, 0),
                ("nobody", 1, 0),
                // `mmap` and `munmap`, and the mapping is one piece of the heap.
                ("stack", 2, 1),
                ("alone", 0, 0),
            ] {
                let rounds = of_threads(ROUNDS, cpus, what, None, rounds::NOBODY_ELSE);
                let name = format!("{what} on {cpus} CPUs");
                let cost = [
                    (Count::Call, calls),
                    (Count::PieceOut, pieces),
                    (Count::PieceBack, pieces),
                ];
                rounds.each_cost(&name, &cost);
                rounds.each_cost(&name, &NOTHING);
                rounds.each_cost_in_all(&name, &[(Count::Alarm, 0)]);
                rounds.on(
                    cpus,
                    &name,
                    Turns {
                        alone: 0,
                        most: 0,
                        once: 0,
                    },
                )
            }
        }
    })
}
/// One thread wakes another one at a number, and sleeps until that has done the same.
#[test]
fn there_and_back_costs_exactly_this() {
    // Each of them wakes once and sleeps once.
    const CALLS: i64 = 4;
    /// A page for the other one's number, a wake there, its stack, `clone`, its `exit`, two waits for its end, the last line, and the end.
    const ONCE: i64 = 9;
    const TURNS: Turns = Turns {
        alone: 2,
        // As many as there are wakes. Whoever is faster finds the new number, and doesn't sleep.
        most: 2,
        // The other one begins, and the first one waits for its end.
        once: 2,
    };
    alone(|| {
        for cpus in [1, 2] {
            let rounds = of_threads(ROUNDS, cpus, "passes", None, rounds::OF_THERE_AND_BACK);
            let name = format!("there and back on {cpus} CPUs");
            rounds.each_cost(&name, &NOTHING);
            rounds.on(cpus, &name, TURNS);
            if cpus == 1 {
                rounds.each_cost(&name, &[(Count::Call, CALLS)])
            } else {
                // The other one may see the new number before it is woken, do its part and sleep again. Then this wake is for nothing, and
                // it asks once more. So there is at most one call more for each wake.
                rounds.did_at_most(&name, &[Count::Call], ONCE, CALLS + 2)
            }
        }
    })
}
/// A thread is made, ends at once, and somebody waits for its end. All of them have the same stack, one after the other.
#[test]
fn a_threads_life_costs_exactly_this() {
    // `clone`, `exit`, and the wait at the place where its number goes.
    const CALLS: i64 = 3;
    /// The last line, and the end.
    const ONCE: i64 = 2;
    /// The thread, its role, what its process and its family know of it, and the list of who has sent the signals that wait for it alone.
    const PIECES: i64 = 7;
    // It begins, and whoever waits for it is woken. None of them waits for the kernel: each lock that one could sleep for is only read
    // here.
    const TURNS: Turns = Turns {
        alone: 2,
        most: 2,
        once: 0,
    };
    alone(|| {
        for cpus in [1, 2] {
            let rounds = of_threads(ROUNDS, cpus, "lives", None, rounds::OF_A_THREADS_LIFE);
            let name = format!("a thread's life on {cpus} CPUs");
            let cost = [
                // Its page is there since the first one, and so are all others.
                (Count::Fault, 0),
                (Count::Flush, 0),
                (Count::RightBack, 0),
                (Count::FrameOut, 0),
                (Count::FrameBack, 0),
                (Count::PageCopied, 0),
                (Count::ListCopied, 0),
                (Count::StackOut, 1),
                (Count::StackBack, 1),
                (Count::PieceOut, PIECES),
                (Count::PieceBack, PIECES),
                // Its number, for whoever has made it.
                (Count::Copy, 1),
            ];
            rounds.each_cost(&name, &cost);
            rounds.on(cpus, &name, TURNS);
            if cpus == 1 {
                rounds.each_cost(&name, &[(Count::Call, CALLS)])
            } else {
                // Its place is 0 before anybody is woken there. If the next thread is there by then, whoever waits for that one is woken
                // for nothing, and asks once more.
                rounds.did_at_most(&name, &[Count::Call], ONCE, CALLS + 1)
            }
        }
    })
}
/// Memory that nobody has touched before. It costs a fault, however many threads there are, and no CPU has to flush.
#[test]
fn a_new_page_costs_exactly_this() {
    /// The kernel brings so many at once to whoever goes through new memory in order.
    const TOGETHER: i64 = 64;
    alone(|| {
        for (cpus, others) in [(1, 0), (1, 3), (2, 0), (2, 3)] {
            for (what, rounds, pages) in [("page", ROUNDS, 1), ("pages", 3, TOGETHER)] {
                let rounds = of_threads(rounds, cpus, what, Some(others), rounds::OF_SLEEPERS);
                let name = format!("{what} beside {others} threads on {cpus} CPUs");
                rounds.each_cost(&name, &[(Count::Flush, 0)]);
                // On two CPUs these other threads begin at the same time as the first one goes on. If two of them want the same page then,
                // that is a fault for each, and a page for nothing.
                if cpus == 1 || others == 0 {
                    let cost = [
                        (Count::Fault, 1),
                        (Count::FrameOut, pages),
                        (Count::FrameBack, pages),
                        (Count::PageCopied, 0),
                        (Count::ListCopied, 0),
                        (Count::Copy, 0),
                        (Count::Call, 0),
                    ];
                    rounds.each_cost(&name, &cost);
                    rounds.on(
                        cpus,
                        &name,
                        Turns {
                            alone: 0,
                            most: 0,
                            once: 0,
                        },
                    )
                }
            }
        }
    })
}
