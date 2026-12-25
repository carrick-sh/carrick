//! Throwaway: runs a program on the kernel that ships, and prints what it says.
use carrick::{Machine, Running, Stdio, System, LaunchSpec};
use carrick_bare::build_kernel_as;
use carrick_ladder::{programs, run::launch};
use std::time::{Duration, Instant};
fn tsc() -> u64 { unsafe { core::arch::x86_64::_rdtsc() } }
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (cpus, mib): (u32, u64) = (a[0].parse().unwrap(), a[1].parse().unwrap());
    let ships = "carrick-kernel-linux";
    let kernel = System::from_kernel_file(build_kernel_as("release", ships, ships));
    let (i, t) = (Instant::now(), tsc());
    std::thread::sleep(Duration::from_millis(100));
    let mhz = (tsc() - t) as f64 / i.elapsed().as_micros() as f64;
    for arg in &a[2..] {
        let machine = Machine::builder(kernel.clone()).cpus(cpus).memory(mib << 20).start(Duration::from_secs(60)).unwrap();
        let spec = LaunchSpec { stdout: Stdio::Piped, ..launch(programs::named("forks"), &[arg]) };
        let out = machine.run(spec).and_then(Running::wait_with_output).unwrap();
        let text = String::from_utf8_lossy(&out.stdout.bytes).into_owned();
        machine.shutdown(Duration::ZERO).unwrap();
        let mut line = format!("{arg}: {:?}", out.end);
        for l in text.lines() {
            let (w, n) = l.rsplit_once(' ').unwrap();
            if !w.contains("cycles") { line += &format!(" | {w} {n}"); continue }
            line += &format!(" | {} {:.0} us", w.replace(", cycles:", ""), n.parse::<f64>().unwrap() / mhz);
        }
        println!("{line}");
    }
}
