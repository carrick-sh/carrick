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
use std::{env, num::NonZeroUsize, time::{Duration, Instant}};

fn main() {
    let words: Vec<_> = env::args().skip(1).collect();
    let [turns, rows, files @ ..] = &words[..] else { panic!("TURNS ROWS NAME=FILE...") };
    let turns: usize = turns.parse().expect("a number");
    let all = cpus::of_this_linux().expect("its CPUs");
    let side = SideCpus::of(&all, NonZeroUsize::new(8).expect("8")).expect("8 CPUs");
    side.tie().expect("tied");
    let files: Vec<_> = (files.iter())
        .map(|word| word.split_once('=').expect("NAME=FILE"))
        .map(|(name, file)| (name, System::from_kernel_file(std::fs::read(file).expect("a kernel"))))
        .collect();
    for row in rows.split(',') {
        let (name, rounds) = match row.split_once('=') {
            Some((name, rounds)) => (name, Some(Rounds(rounds.parse().expect("rounds")))),
            None => (row, None),
        };
        let mut timed = *TIMED.iter().chain(MEASURED).find(|timed| timed.name == name).expect("a row");
        timed.rounds = rounds.or(timed.rounds);
        let mut took = vec![Vec::new(); files.len()];
        for turn in 0..turns {
            for nth in 0..files.len() {
                let which = (turn + nth) % files.len();
                let machine = Machine::builder(files[which].1.clone()).cpus(8).memory(MEMORY);
                let machine = machine.start(Duration::from_secs(600)).expect("a machine");
                let launch = LaunchSpec { stdout: Stdio::Piped, ..launch_timed(&timed).expect("its image") };
                let start = Instant::now();
                let output = machine.run(launch).and_then(Running::wait_with_output).expect("it runs");
                took[which].push(start.elapsed().as_secs_f64());
                assert_eq!(status(output.end), RecordStatus::Exited(0), "{name}");
                if env::var_os("COUNTS").is_some() {
                    let [idle, emptied, switches, pieces, frames] =
                        [Count::LostTooMuch, Count::StaleRefusal, Count::Switch, Count::PieceOut, Count::FrameOut].map(|what| machine.count_so_far(what));
                    println!("  {}: idle {idle}, emptied {emptied}, switches {switches}, pieces out {pieces}, frames out {frames}", files[which].0);
                }
                machine.shutdown(Duration::ZERO).expect("every CPU halts");
            }
        }
        println!("\n{name} {:?}, {turns} turns", timed.rounds.map(|rounds| rounds.0));
        let base = took[0].clone();
        for ((kernel, _), took) in files.iter().zip(&took) {
            let mut sorted = took.clone();
            sorted.sort_by(f64::total_cmp);
            let mut ratio: Vec<_> = took.iter().zip(&base).map(|(took, base)| took / base).collect();
            ratio.sort_by(f64::total_cmp);
            let half = sorted.len() / 2;
            println!(
                "  {kernel:16} median {:.3} s  least {:.3}  most {:.3}  against the first, by turns: {:.2} ({:.2} to {:.2})",
                sorted[half], sorted[0], sorted[sorted.len() - 1], ratio[half], ratio[ratio.len() / 4], ratio[ratio.len() * 3 / 4]
            );
        }
    }
}
