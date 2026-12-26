//! Scratch, not for a commit: one row of `against-docker` on carrick alone, so that a trace can lie on it.
//! `zz-row NAME CPUS TIMES [used]`
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{
    programs::{self, MEASURED},
    run::{launch, launch_timed},
};
use std::time::{Duration, Instant};
const LIMIT: Duration = Duration::from_secs(600);
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let timed = MEASURED.iter().find(|timed| timed.name == args[0]).expect("a row");
    let cpus: u32 = args[1].parse().unwrap();
    let times: usize = args[2].parse().unwrap();
    let ships = "carrick-kernel-linux";
    let kernel = System::from_kernel_file(build_kernel_as("release", ships, ships));
    let pages = {
        let word = &timed.args()[0];
        let mut words = word.split(' ').map(|word| word.parse::<f64>().unwrap_or(0.0));
        words.next().unwrap() * words.next().unwrap() * 256.0
    };
    for _ in 0..times {
        let machine = Machine::builder(kernel.clone()).cpus(cpus).memory(carrick_ladder::times::MEMORY).start(LIMIT).expect("a machine");
        if args.get(3).is_some() {
            let uses = LaunchSpec { stdout: Stdio::Piped, ..launch(programs::named("forks"), &["0", "512"]) };
            machine.run(uses).and_then(Running::wait_with_output).expect("it runs");
        }
        let before = machine.counts();
        let start = Instant::now();
        let spec = LaunchSpec { stdout: Stdio::Piped, ..launch_timed(timed).expect("its image") };
        let output = machine.run(spec).and_then(Running::wait_with_output).expect("it runs");
        let took = start.elapsed();
        println!("{} on {cpus} CPUs: {:.3?}, {:.3} us a page, {:?}", timed.name, took, took.as_secs_f64() * 1e6 / pages, output.end);
        let after = machine.counts();
        let more: Vec<u64> = after.iter().zip(before).map(|(a, b)| a - b).collect();
        let _ = &more; if false { table(&more, pages, took, cpus) }
    }
}

fn table(more: &[u64], pages: f64, took: Duration, cpus: u32) {
    // SAFETY: it reads a register.
    let ticks_a_second = {
        let (from, since) = (now(), Instant::now());
        std::thread::sleep(Duration::from_millis(100));
        (now() - from) as f64 / since.elapsed().as_secs_f64()
    };
    let ns = |ticks: u64| ticks as f64 / ticks_a_second * 1e9 / pages;
    let all = took.as_secs_f64() * 1e9 * f64::from(cpus) / pages;
    println!("  all CPUs together have {all:.0} ns for a page. Faults {}, calls {}", more[3], more[0]);
    println!("  in faults {:.0} ns, in calls {:.0} ns, clearing frames {:.0} ns ({:.2} times)", ns(more[66]), ns(more[68]), ns(more[64]), more[65] as f64 / pages);
    println!("  {:<10} {:>12} {:>12} {:>12} {:>12} {:>9}", "level", "holds a page", "waits a page", "waited, ns", "held, ns", "waited, %");
    let names = ["Family", "Signals", "Container", "Members", "Object", "Pages", "Tables", "Timer", "Cpu", "Heap", "Node"];
    let mut sums = [0.0; 4];
    for (which, name) in names.iter().enumerate() {
        let [waits, waited, holds, held] = [0, 1, 2, 3].map(|n| more[20 + 4 * which + n]);
        let row = [holds as f64 / pages, waits as f64 / pages, ns(waited), ns(held)];
        for (sum, one) in sums.iter_mut().zip(row) { *sum += one }
        if waits + holds > 0 {
            println!("  {name:<10} {:>12.3} {:>12.3} {:>12.1} {:>12.1} {:>9.1}", row[0], row[1], row[2], row[3], row[2] / all * 100.0);
        }
    }
    println!("  {:<10} {:>12.3} {:>12.3} {:>12.1} {:>12.1} {:>9.1}", "all", sums[0], sums[1], sums[2], sums[3], sums[2] / all * 100.0);
}
#[cfg(target_arch = "x86_64")]
fn now() -> u64 {
    // SAFETY: every CPU of ours has it.
    unsafe { std::arch::x86_64::_rdtsc() }
}
#[cfg(target_arch = "aarch64")]
fn now() -> u64 {
    let ticks: u64;
    // SAFETY: it reads a counter that every program may read.
    unsafe { std::arch::asm!("mrs {}, cntvct_el0", out(reg) ticks) };
    ticks
}
