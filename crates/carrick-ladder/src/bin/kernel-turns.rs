//! Only on this measuring branch: several kernel files by fine turns, without Docker. `kernel-turns TURNS ROW[=ROUNDS],... NAME=FILE...`
//!
//! Each turn times each file once, and each turn begins with the next one. So a slow state of the host meets all of them.
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_ladder::{
    cpus::{self, SideCpus},
    native::RecordStatus,
    programs::{MEASURED, Rounds, TIMED},
    run::{launch_timed, status},
    times::MEMORY,
};
use carrick_wire::Count;
use std::{
    env,
    num::NonZeroUsize,
    time::{Duration, Instant},
};

/// What others took from this machine's CPUs so far, and all of their time.
fn others() -> [u64; 2] {
    let text = std::fs::read_to_string("/proc/stat").expect("Linux counts");
    let all: Vec<u64> = text
        .lines()
        .next()
        .expect("a line")
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(|n| n.parse().expect("a number"))
        .collect();
    [all[7], all.iter().sum()]
}
fn main() {
    let words: Vec<_> = env::args().skip(1).collect();
    let [turns, rows, files @ ..] = &words[..] else {
        panic!("TURNS ROWS NAME=FILE...")
    };
    let turns: usize = turns.parse().expect("a number");
    let all = cpus::of_this_linux().expect("its CPUs");
    let side = SideCpus::of(&all, NonZeroUsize::new(8).expect("8")).expect("8 CPUs");
    side.tie().expect("tied");
    let files: Vec<_> = (files.iter())
        .map(|word| word.split_once('=').expect("NAME=FILE"))
        .map(|(name, file)| {
            (
                name,
                System::from_kernel_file(std::fs::read(file).expect("a kernel")),
            )
        })
        .collect();
    for row in rows.split(',') {
        let (name, rounds) = match row.split_once('=') {
            Some((name, rounds)) => (name, Some(Rounds(rounds.parse().expect("rounds")))),
            None => (row, None),
        };
        let mut timed = *TIMED
            .iter()
            .chain(MEASURED)
            .find(|timed| timed.name == name)
            .expect("a row");
        timed.rounds = rounds.or(timed.rounds);
        let mut took = vec![Vec::new(); files.len()];
        let before = others();
        let mut quiet = 0;
        for turn in 0..turns {
            let start = others();
            for nth in 0..files.len() {
                let which = (turn + nth) % files.len();
                let machine = Machine::builder(files[which].1.clone())
                    .cpus(8)
                    .memory(MEMORY);
                let machine = machine.start(Duration::from_secs(600)).expect("a machine");
                let launch = LaunchSpec {
                    stdout: Stdio::Piped,
                    ..launch_timed(&timed).expect("its image")
                };
                let start = Instant::now();
                let output = machine
                    .run(launch)
                    .and_then(Running::wait_with_output)
                    .expect("it runs");
                took[which].push(start.elapsed().as_secs_f64());
                assert_eq!(status(output.end), RecordStatus::Exited(0), "{name}");
                if let Some(to) = env::var_os("HOLDS") {
                    let mut text = format!(
                        "calls {} switches {}\n",
                        machine.count_so_far(Count::Call),
                        machine.count_so_far(Count::Switch)
                    );
                    for hold in machine.holds() {
                        text += &format!("{}\n", hold.map(|n| n.to_string()).join(" "))
                    }
                    std::fs::write(
                        std::path::Path::new(&to).join(format!("{name}.{}.{turn}", files[which].0)),
                        text,
                    )
                    .expect("written");
                }
                machine.shutdown(Duration::ZERO).expect("every CPU halts");
            }
            // Said before the first look at a time: a turn counts if others had less than 5% of the CPUs in all of it.
            let [taken, all] = [0, 1].map(|nth| others()[nth] - start[nth]);
            if taken * 20 < all {
                quiet += 1
            } else {
                took.iter_mut().for_each(|took| {
                    took.pop();
                })
            }
        }
        let [taken, all] = [0, 1].map(|nth| others()[nth] - before[nth]);
        println!(
            "\n{name} {:?}, {quiet} quiet turns of {turns}, others had {:.1}% of the CPUs",
            timed.rounds.map(|rounds| rounds.0),
            100.0 * taken as f64 / all as f64
        );
        if quiet == 0 {
            continue;
        }
        let base = took[0].clone();
        for ((kernel, _), took) in files.iter().zip(&took) {
            let mut sorted = took.clone();
            sorted.sort_by(f64::total_cmp);
            let mut ratio: Vec<_> = took
                .iter()
                .zip(&base)
                .map(|(took, base)| took / base)
                .collect();
            ratio.sort_by(f64::total_cmp);
            let half = sorted.len() / 2;
            println!(
                "  {kernel:16} median {:.3} s  least {:.3}  most {:.3}  against the first, by turns: {:.2} ({:.2} to {:.2})",
                sorted[half],
                sorted[0],
                sorted[sorted.len() - 1],
                ratio[half],
                ratio[ratio.len() / 4],
                ratio[ratio.len() * 3 / 4]
            );
        }
    }
}
