//! The threaded process stress on carrick: `docs/design/SLICE5.md`, 1.1 and 5.12. `programs/stress.rs` says what it does, and what Linux may
//! answer. If anything else comes, it ends with 1 and says seed, scenario, group and round.
//!
//! A pull request plays a few hundred rounds. For longer:
//!
//! `CARRICK_MINUTES=30 cargo test --release -p carrick-ladder --test stress -- --ignored --nocapture --exact for_many_minutes`
//!
//! `CARRICK_STRESS='7 1000 8 S2/1/17'` gives the program these arguments instead, once on each number of CPUs. So a round that was wrong is
//! played again.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Machine, System};
use carrick_bare::{HangLimit, build_kernel, step};
use carrick_ladder::{
    native::RecordStatus,
    programs::Case,
    run::{ANSWERS, launch_case, status, until, watched, within},
};
use carrick_wire::Count;
use std::{
    env,
    io::{self, Write},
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
/// Each kind of each scenario, and nobody else beside it. So each of them has a mistake in the kernel that it notices itself.
#[test]
fn each_scenario_ends_as_on_linux() {
    LazyLock::force(&KERNEL);
    carrick_bare::alone(HANGS * 2, || {
        let machine = Stressed::new(2);
        // Those that run a new program come last. Whatever is wrong with a call shows there too, and says less.
        for scenario in ["S6", "S1", "S5", "S9", "S2"] {
            machine.plays(&["1", "12", "4", scenario].map(String::from));
            machine.has_all_back()
        }
        machine.ends()
    })
}
/// Another seed each time.
#[test]
#[ignore = "it takes as long as you like, and 30 minutes if you don't say"]
fn for_many_minutes() {
    LazyLock::force(&KERNEL);
    let minutes = env::var("CARRICK_MINUTES").map_or(30, |n| n.parse().expect("a number"));
    let asked = env::var("CARRICK_STRESS").ok();
    let time = Duration::from_secs(60 * minutes);
    carrick_bare::alone(HangLimit::secs(60 * minutes + 600), move || {
        if let Some(asked) = asked {
            let args: Vec<_> = asked.split_whitespace().map(String::from).collect();
            for cpus in CPUS {
                let machine = Stressed::new(cpus);
                machine.plays(&args);
                machine.ends()
            }
            return;
        }
        const ROUNDS: u64 = 500;
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let first = now.expect("it's after 1970").as_secs();
        let begin = Instant::now();
        let mut seeds = first..;
        for cpus in CPUS {
            let machine = Stressed::new(cpus);
            let until = Instant::now() + time / CPUS.len() as u32;
            while Instant::now() < until {
                let seed = seeds.next().expect("there are many");
                machine.plays(&[seed, ROUNDS, u64::from(cpus) * 2].map(|n| n.to_string()))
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
        .expect("our stderr")
    })
}

struct Stressed {
    machine: Machine,
    cpus: u32,
    /// The frames, pieces and stacks that it had in use before any program.
    itself: [u64; 3],
}
impl Stressed {
    fn new(cpus: u32) -> Stressed {
        let kernel = System::from_kernel_file(KERNEL.clone());
        let machine = Machine::builder(kernel).cpus(cpus).memory(256 << 20);
        let machine = watched(machine.start(HANGS.time()).expect("a machine"));
        let itself = used(&machine.counts());
        Stressed {
            machine,
            cpus,
            itself,
        }
    }
    /// The program once, with these arguments. If it hangs, the kernel says who waits for what, and its last line says in which round.
    fn plays(&self, args: &[String]) {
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
            brings: &["stress"],
            ..Case::plain("stress")
        };
        let running = self.machine.run(launch_case(&case)).expect("a launch");
        let (tell, ended) = channel();
        thread::spawn(move || tell.send(running.wait_with_output()));
        let Ok(output) = ended.recv_timeout(HANGS.time()) else {
            let says = self.machine.give_up(ANSWERS.time());
            panic!(
                "`stress {}` on {} CPUs hangs\n{says}",
                words.join(" "),
                self.cpus
            )
        };
        let output = output.expect("it runs");
        let [out, err] = [&output.stdout.bytes, &output.stderr.bytes];
        let said = String::from_utf8_lossy(out);
        let is_right = said.contains("rounds, and each was as on Linux: ") && err.is_empty();
        assert!(
            is_right && status(output.end) == RecordStatus::Exited(0),
            "`stress {}` on {} CPUs ends with {:?}:\n{}{}",
            words.join(" "),
            self.cpus,
            output.end,
            last_lines(&said),
            String::from_utf8_lossy(err)
        );
        step()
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
