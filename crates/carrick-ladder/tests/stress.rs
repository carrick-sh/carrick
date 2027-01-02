//! The threaded process stress on carrick: `docs/design/SLICE5.md`, 1.1 and 5.12. `programs/stress.rs` says what it does, and what Linux may
//! answer. `programs/stress_files.rs` does the same for files: `docs/design/SLICE6.md`, 6.10. If anything else comes, it ends with 1 and says seed, scenario, group and round.
//!
//! A pull request plays a few hundred rounds. For longer, and to see how often what is meant has met:
//!
//! `CARRICK_MINUTES=30 cargo test --release -p carrick-ladder --test stress -- --ignored --nocapture --exact for_many_minutes`
//!
//! `CARRICK_STRESS='7 1000 8 S2/1/17'` gives the program these arguments instead, once on each number of CPUs. So a round that was wrong is
//! played again. With files it's the same: the test `files_for_many_minutes`, and a folder among the words, as in `'7 1000 8 F2/1/17 /plays alone'`.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Machine, System};
use carrick_bare::{HangLimit, build_kernel, step};
use carrick_ladder::{
    facts::{Mib, Mounted},
    native::RecordStatus,
    programs::Case,
    run::{ANSWERS, launch_case_on, status, until, watched, within},
};
use carrick_wire::Count;
use std::{
    collections::BTreeMap,
    env,
    io::{self, Write},
    iter,
    sync::{LazyLock, mpsc::channel},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
const CPUS: [u32; 2] = [2, 4];
/// Far longer than one run takes.
const HANGS: HangLimit = HangLimit::secs(60);

/// All scenarios together, with twice as many threads as CPUs or more. After 20 rounds and after 40 the machine has as much in
/// use as before them.
#[test]
fn each_round_ends_as_on_linux() {
    LazyLock::force(&KERNEL);
    carrick_bare::alone(HANGS * 2, || {
        for cpus in CPUS {
            let machine = Stressed::new(cpus);
            for rounds in [20, 40] {
                machine.plays(&[1, rounds, u64::from(cpus) * 2].map(|n| n.to_string()));
                machine.has_all_back()
            }
            machine.ends()
        }
    })
}
/// Each kind of this scenario, and nobody else beside it. So each of them has a mistake in the kernel that it notices itself, but for N13.
///
/// Each is a test of its own. In one test for all, whichever scenario comes first and notices a mistake would hide the one that its list
/// means, and which one that is would be chance (#5670).
fn alone(scenario: &'static str, rounds: u32) {
    LazyLock::force(&KERNEL);
    carrick_bare::alone(HANGS * 2, move || {
        let machine = Stressed::new(2);
        machine.plays(&["1", &rounds.to_string(), "4", scenario].map(String::from));
        machine.has_all_back();
        machine.ends()
    })
}
#[test]
fn s1_ends_as_on_linux() {
    alone("S1", 12)
}
#[test]
fn s2_ends_as_on_linux() {
    alone("S2", 12)
}
/// It has 20 kinds, and chance says who sends the signal and with which flags. The others have no more than that.
#[test]
fn s3_ends_as_on_linux() {
    alone("S3", 160)
}
#[test]
fn s5_ends_as_on_linux() {
    alone("S5", 12)
}
#[test]
fn s6_ends_as_on_linux() {
    alone("S6", 12)
}
#[test]
fn s7_ends_as_on_linux() {
    alone("S7", 12)
}
#[test]
fn s8_ends_as_on_linux() {
    alone("S8", 12)
}
#[test]
fn s9_ends_as_on_linux() {
    alone("S9", 12)
}
#[test]
fn n8_ends_as_on_linux() {
    alone("N8", 12)
}
#[test]
fn n12_ends_as_on_linux() {
    alone("N12", 12)
}
/// It asks the kernel, and is no witness for a planted mistake. Which sleeps hit the same thread each time depends on how fast the CPU is: with
/// `AnArrivalEndsAnyTurn`, 3 of 50 lengths did so on one machine, and none on another. The tests in `turns` make that arrival happen. Only one
/// round of ten plays.
#[test]
fn n13_ends_as_on_linux() {
    alone("N13", 500)
}
/// A scenario with files, each kind of it, in a tree in memory for it alone. With one CPU nobody meets but by turns.
fn with_files(scenario: &'static str, rounds: u32) {
    in_a_tree(&FILES, [scenario, "/plays"], [rounds, 4])
}
fn in_a_tree(plays: &'static Plays, words: [&'static str; 2], [rounds, threads]: [u32; 2]) {
    LazyLock::force(&KERNEL);
    carrick_bare::alone(HANGS * 2, move || {
        for cpus in [1, 2, 4] {
            let machine = Stressed::playing(plays, cpus);
            let numbers = [1, rounds, threads].map(|n| n.to_string());
            let words = [words[0], words[1], "alone"].map(String::from);
            machine.plays(&[numbers, words].concat());
            machine.has_all_back();
            machine.ends()
        }
    })
}
#[test]
fn f1_ends_as_on_linux() {
    with_files("F1", 12)
}
#[test]
fn f2_ends_as_on_linux() {
    with_files("F2", 12)
}
#[test]
fn f3_ends_as_on_linux() {
    with_files("F3", 12)
}
#[test]
fn f4_ends_as_on_linux() {
    with_files("F4", 12)
}
#[test]
fn f5_ends_as_on_linux() {
    with_files("F5", 12)
}
#[test]
fn f6_ends_as_on_linux() {
    with_files("F6", 12)
}
/// One group in a tree of 8 MiB, which it fills until there is no room.
#[test]
fn f8_ends_as_on_linux() {
    in_a_tree(&A_FULL_TREE, ["F8", "/small"], [6, 3])
}
#[test]
fn f9_ends_as_on_linux() {
    with_files("F9", 12)
}
/// One child ends too early and says nothing, and its parent ignores its children. So nobody hears of its end by itself.
#[test]
fn a_child_that_nobody_waits_for_is_missed() {
    LazyLock::force(&KERNEL);
    carrick_bare::alone(HANGS * 2, || {
        let machine = Stressed::new(2);
        let args = ["1", "2", "4", "S1", "broken"].map(String::from);
        let (end, said) = machine.runs(&args);
        assert_eq!(end, RecordStatus::Exited(1), "{said}");
        let says = "seed 1, S1/0/1: so many of its 16 children have come to their end: 15\n";
        assert!(said.contains(says), "{said}");
        machine.has_all_back();
        machine.ends()
    })
}
/// The child whose end is the signal goes before it has come to its line, as if there had been no memory for it. In round 0 its parent sleeps
/// in a `read` that goes on behind the handler, in round 21 it's on its way there, and in round 51 it has blocked the signal. In all three
/// everybody waited for ever, also on Linux (#5682).
#[test]
fn a_sender_that_never_came_is_missed() {
    LazyLock::force(&KERNEL);
    carrick_bare::alone(HANGS * 2, || {
        let machine = Stressed::new(2);
        for (round, line) in [(0, 1), (21, 0), (51, 0)] {
            let args = ["1", "1", "1", &format!("S3/0/{round}"), "broken"].map(String::from);
            let (end, said) = machine.runs(&args);
            assert_eq!(end, RecordStatus::Exited(1), "{said}");
            let says = format!("seed 1, S3/0/{round}: the sender never came to line {line}\n");
            assert!(said.contains(&says), "{said}");
            machine.has_all_back()
        }
        machine.ends()
    })
}
/// In round 27 the sleeper has another child, whose end is a SIGCHLD as well. The sender comes late to its line, and nobody takes the other one's end
/// for its signal.
#[test]
fn a_late_sender_isnt_a_lost_one() {
    LazyLock::force(&KERNEL);
    carrick_bare::alone(HANGS * 2, || {
        let machine = Stressed::new(2);
        machine.plays(&["1", "1", "1", "S3/0/27", "late"].map(String::from));
        machine.has_all_back();
        machine.ends()
    })
}
/// The program may end with 0 only if nobody has said anything else.
#[test]
fn only_its_own_lines_are_fine() {
    let args = ["7", "2", "8"].map(String::from);
    let good = "groups: 5\nseed 7, round 0\nseed 7, round 1\nrounds, and each was as on Linux: 2\n";
    assert_eq!(is_as_on_linux(&args, good), Ok(()));
    let round = "seed 7, round 1\n";
    let child = "this program can't go on. It has come to line 9\n";
    let bad = [
        good.replace(round, &format!("{child}{round}")),
        good.replace(round, ""),
        good.replace("Linux: 2", "Linux: 1"),
        format!("{good}{child}"),
        String::new(),
    ];
    for bad in bad {
        assert!(is_as_on_linux(&args, &bad).is_err(), "{bad}")
    }
    let again = ["7", "2", "8", "S2/1/17", "counts"].map(String::from);
    let good = "groups: 1\nseed 7, round 17\nseed 7, round 17\nrounds, and each was as on Linux: 2\n  S2: it's killed: 3\n";
    assert_eq!(is_as_on_linux(&again, good), Ok(()));
    assert!(is_as_on_linux(&args, good).is_err(), "another round")
}
/// Another seed each time. In the end it says how often each result has come.
#[test]
#[ignore = "it takes as long as you like, and 30 minutes if you don't say"]
fn for_many_minutes() {
    many_minutes(&THREADS, &[])
}
/// The same with files, but for `F8`, which wants a tree for itself. `F7` comes later.
#[test]
#[ignore = "it takes as long as you like, and 30 minutes if you don't say"]
fn files_for_many_minutes() {
    many_minutes(
        &FILES,
        &["F1", "F2", "F3", "F4", "F5", "F6", "F9", "/plays", "alone"],
    )
}
fn many_minutes(plays: &'static Plays, words: &'static [&'static str]) {
    LazyLock::force(&KERNEL);
    let minutes = env::var("CARRICK_MINUTES").map_or(30, |n| n.parse().expect("a number"));
    let asked = env::var("CARRICK_STRESS").ok();
    let time = Duration::from_secs(60 * minutes);
    carrick_bare::alone(HangLimit::secs(60 * minutes + 600), move || {
        if let Some(asked) = asked {
            let args: Vec<_> = asked.split_whitespace().map(String::from).collect();
            for cpus in CPUS {
                let machine = Stressed::playing(plays, cpus);
                machine.plays(&args);
                machine.has_all_back();
                machine.ends()
            }
            return;
        }
        let words: Vec<_> = iter::once(&"counts")
            .chain(words)
            .map(|word| word.to_string())
            .collect();
        const ROUNDS: u64 = 500;
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let first = now.expect("it's after 1970").as_secs();
        let begin = Instant::now();
        let mut seeds = first..;
        let mut counts = BTreeMap::new();
        for cpus in CPUS {
            let machine = Stressed::playing(plays, cpus);
            let until = Instant::now() + time / CPUS.len() as u32;
            while Instant::now() < until {
                let seed = seeds.next().expect("there are many");
                let numbers = [seed, ROUNDS, u64::from(cpus) * 2].map(|n| n.to_string());
                let said = machine.plays(&[&numbers[..], &words].concat());
                // Here, so that whoever reads a failure knows the seed that has left something.
                machine.has_all_back();
                for (what, count) in said.lines().filter_map(a_count) {
                    *counts.entry(what.to_owned()).or_insert(0) += count
                }
            }
            machine.ends()
        }
        // Not with `println!`: of a test that passes, nobody would see that.
        writeln!(
            io::stderr(),
            "\n{} times {ROUNDS} rounds of all scenarios, on {CPUS:?} CPUs, in {:.0?}, from seed {first} on. Each was as on Linux",
            seeds.start - first,
            begin.elapsed()
        )
        .expect("our stderr");
        for (what, count) in counts {
            let but = if count == 0 {
                " <- NEVER. What is meant here has not been tried"
            } else {
                ""
            };
            writeln!(io::stderr(), "{what}: {count}{but}").expect("our stderr")
        }
    })
}

/// A program, and the trees in memory that it finds.
type Plays = (Case, &'static [Mounted]);
const THREADS: Plays = (of("stress", &["stress"]), &[]);
const FILES: Plays = (
    of("stress_files", &["stress_files"]),
    &[Mounted::new("/plays", Mib(64)).may_run()],
);
const A_FULL_TREE: Plays = (
    of("stress_files-full", &["stress_files"]),
    &[Mounted::new("/small", Mib(8))],
);
const fn of(name: &'static str, brings: &'static [&'static str]) -> Case {
    Case {
        name,
        brings,
        ..Case::plain(brings[0])
    }
}
struct Stressed {
    plays: &'static Plays,
    machine: Machine,
    cpus: u32,
    /// The frames, pieces and stacks that it had in use before any program.
    itself: [u64; 3],
}
impl Stressed {
    fn new(cpus: u32) -> Stressed {
        Stressed::playing(&THREADS, cpus)
    }
    fn playing(plays: &'static Plays, cpus: u32) -> Stressed {
        let kernel = System::from_kernel_file(KERNEL.clone());
        let machine = Machine::builder(kernel).cpus(cpus).memory(256 << 20);
        let machine = watched(machine.start(HANGS.time()).expect("a machine"));
        let itself = used(&machine.counts());
        Stressed {
            plays,
            machine,
            cpus,
            itself,
        }
    }
    /// The program once, with these arguments, and what it has said. Everything was as on Linux.
    fn plays(&self, args: &[String]) -> String {
        let (end, said) = self.runs(args);
        let is_right = match end {
            RecordStatus::Exited(0) => is_as_on_linux(args, &said),
            other @ (RecordStatus::Exited(_) | RecordStatus::Signalled(_)) => {
                Err(format!("it ends with {other:?}"))
            }
        };
        if let Err(why) = is_right {
            panic!(
                "`{} {}` on {} CPUs: {why}\n{}",
                self.plays.0.name,
                args.join(" "),
                self.cpus,
                last_lines(&said)
            )
        }
        step();
        said
    }
    /// The same, however it ends. If it hangs, the kernel says who waits for what, and its last line says in which round.
    fn runs(&self, args: &[String]) -> (RecordStatus, String) {
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        // A case lives as long as the test, and there are few.
        let args: &'static [&'static str] = Box::leak(
            words
                .iter()
                .map(|word| &*String::leak(word.to_string()))
                .collect(),
        );
        let case = Case {
            args,
            ..self.plays.0
        };
        let running = self
            .machine
            .run(launch_case_on(self.plays.1, &case))
            .expect("a launch");
        let (tell, ended) = channel();
        thread::spawn(move || tell.send(running.wait_with_output()));
        let Ok(output) = ended.recv_timeout(HANGS.time()) else {
            let says = self.machine.give_up(ANSWERS.time());
            panic!(
                "`{} {}` on {} CPUs hangs\n{says}",
                self.plays.0.name,
                words.join(" "),
                self.cpus
            )
        };
        let output = output.expect("it runs");
        let [out, err] = [&output.stdout.bytes, &output.stderr.bytes];
        let err = String::from_utf8_lossy(err);
        assert!(err.is_empty(), "nobody writes there: {err}");
        (
            status(output.end),
            String::from_utf8_lossy(out).into_owned(),
        )
    }
    /// The program has ended, and what is left of it goes on another CPU. Nobody is told when that is over, so this looks until it is.
    fn has_all_back(&self) {
        let is_back = || used(&self.machine.counts()) == self.itself;
        if let Err(why) = until(&self.machine, within(HANGS.time()), is_back) {
            panic!(
                "frames, pieces and stacks don't come back to {:?}: {why}",
                self.itself
            )
        }
    }
    fn ends(self) {
        let counts = self
            .machine
            .shutdown_counted(Duration::ZERO, ANSWERS.time());
        let counts = counts.expect("every CPU halts, and the kernel finds nothing wrong");
        let unknown = counts.kernel[Count::UnknownCall as usize];
        assert_eq!(unknown, 0, "calls that carrick doesn't know");
        assert_eq!(
            used(&counts.kernel),
            [0; 3],
            "frames, pieces and stacks that are left"
        )
    }
}
/// Whether these are the program's own lines, all of them and nobody else's. A child may have said that something is wrong, and nobody has heard of
/// its end.
fn is_as_on_linux(args: &[String], said: &str) -> Result<(), String> {
    let [seed, rounds, _, words @ ..] = args else {
        return Err("it needs three numbers".into());
    };
    let rounds: u64 = rounds.parse().expect("a number");
    // `S2/1/17` plays round 17 each time, and `/plays` is a folder.
    let mut scenarios = words.iter().filter(|word| !word.starts_with('/'));
    let again = scenarios.find_map(|word| word.rsplit_once('/'));
    let turns = (0..rounds).map(|turn| {
        let round = again.map_or(turn.to_string(), |(_, round)| round.into());
        format!("seed {seed}, round {round}")
    });
    let end = format!("rounds, and each was as on Linux: {rounds}");
    let mut lines = said.lines();
    let first = lines.next().and_then(|line| line.strip_prefix("groups: "));
    if first.is_none_or(|groups| groups.parse::<u32>().is_err()) {
        return Err("it doesn't say how many groups there are".into());
    }
    for wanted in turns.chain([end]) {
        let line = lines.next();
        if line != Some(&wanted) {
            return Err(format!("`{wanted}` is due, and there is {line:?}"));
        }
    }
    let counts = words.iter().any(|word| word == "counts");
    match lines.find(|line| !counts || a_count(line).is_none()) {
        None => Ok(()),
        Some(more) => Err(format!("behind its end there is `{more}`")),
    }
}
/// `  S1: what has come: 7`
fn a_count(line: &str) -> Option<(&str, u64)> {
    let its = line
        .strip_prefix("  ")
        .filter(|its| its.starts_with(['S', 'N', 'F']));
    let (what, count) = its?.rsplit_once(": ")?;
    Some((what, count.parse().ok()?))
}
fn used(counts: &[u64]) -> [u64; 3] {
    [
        (Count::FrameOut, Count::FrameBack),
        (Count::PieceOut, Count::PieceBack),
        (Count::StackOut, Count::StackBack),
    ]
    .map(|(out, back)| counts[out as usize] - counts[back as usize])
}
fn last_lines(all: &str) -> String {
    let from = all.lines().count().saturating_sub(12);
    all.lines()
        .skip(from)
        .fold(String::new(), |all, line| all + line + "\n")
}
