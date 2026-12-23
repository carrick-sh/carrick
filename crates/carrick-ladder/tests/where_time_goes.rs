//! A spike for #4570, not to land. `lines` writes 4,000,000 lines into a pipe, and a thread of this process reads them.
//! Does it pay if the host looks for more before it answers? Never, always, or only if 4 KiB wait: by turns.
//!   cargo test --locked --release -p carrick-ladder --test where_time_goes -- --nocapture --ignored
//! `RUNS=12` is how often each has its turn, and `CPUS=2,1` for which machines.
use carrick::{LOOKS, LaunchSpec, Machine, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{programs::LINUX, run::launch};
use std::{
    env,
    io::Read,
    sync::atomic::Ordering::Relaxed,
    time::{Duration, Instant},
};
const HOW: [(&str, u64); 3] = [("never", 0), ("always", 1), ("from 4 KiB", 4096)];
/// Seconds, seconds of CPU time, trips, reads.
type Run = [f64; 4];

#[test]
#[ignore = "a spike"]
fn lines() {
    let ships = "carrick-kernel-linux";
    let kernel = System::from_kernel_file(build_kernel_as("release", ships, ships));
    let runs: usize = env::var("RUNS").map_or(12, |n| n.parse().unwrap());
    let cpus = env::var("CPUS").unwrap_or("2,1".into());
    for cpus in cpus.split(',').map(|n| n.parse().unwrap()) {
        let mut all: [Vec<Run>; 3] = Default::default();
        for turn in 0..runs {
            // Each begins as often as the others.
            for n in 0..3 {
                let which = (turn + n) % 3;
                LOOKS.store(HOW[which].1, Relaxed);
                all[which].push(run(&kernel, cpus));
            }
        }
        println!("\n{cpus} CPU, {runs} runs each by turns: median (least to most)");
        println!(
            "| The host looks again | Time, s | CPU time of all, s | Trips | Reads |\n|---|---|---|---|---|"
        );
        for ((how, _), runs) in HOW.iter().zip(&all) {
            let cell = |what: usize, digits: usize| {
                let mut all: Vec<f64> = runs.iter().map(|run| run[what]).collect();
                all.sort_by(f64::total_cmp);
                let (least, most) = (all[0], all[all.len() - 1]);
                let median = (all[(all.len() - 1) / 2] + all[all.len() / 2]) / 2.0;
                format!("{median:.digits$} ({least:.digits$} to {most:.digits$})")
            };
            println!(
                "| {how} | {} | {} | {} | {} |",
                cell(0, 2),
                cell(1, 2),
                cell(2, 0),
                cell(3, 0)
            );
        }
    }
}
fn run(kernel: &System, cpus: u32) -> Run {
    let spec = LINUX.iter().find(|spec| spec.name == "lines").unwrap();
    let machine = Machine::builder(kernel.clone()).cpus(cpus);
    let machine = machine.start(Duration::from_secs(20)).unwrap();
    let what = LaunchSpec {
        stdout: Stdio::Piped,
        ..launch(spec, &[])
    };
    let mut buffer = vec![0; 64 << 10];
    let (start, busy) = (Instant::now(), cpu_time());
    let mut running = machine.run(what).unwrap();
    let mut out = running.take_stdout().unwrap();
    let (mut reads, mut bytes) = (0, 0);
    loop {
        match out.read(&mut buffer).unwrap() {
            0 => break,
            n => bytes += n,
        }
        reads += 1
    }
    running.wait().unwrap();
    let (took, cpu) = (start.elapsed(), cpu_time() - busy);
    assert_eq!(bytes, 4_000_000 * 23);
    let counts = machine.shutdown_counted(Duration::ZERO).unwrap();
    [
        took.as_secs_f64(),
        cpu.as_secs_f64(),
        counts.doorbells as f64,
        f64::from(reads),
    ]
}
/// Of the whole process: the machine's CPUs, carrick's threads and the reader.
fn cpu_time() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: it writes one `timespec`, and that's ours.
    unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut time) };
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}
