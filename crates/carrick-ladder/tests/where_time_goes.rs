//! A spike, not to land: what does each run of `lines` through a pipe cost, and how many trips did it make?
//!   cargo test --release -p carrick-ladder --test where_time_goes -- --nocapture --ignored
use carrick::{LaunchSpec, Machine, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{programs::LINUX, run::launch};
use carrick_wire::Count;
use std::{
    io::Read,
    time::{Duration, Instant},
};
#[test]
#[ignore = "a spike"]
fn lines() {
    let ships = "carrick-kernel-linux";
    let kernel = System::from_kernel_file(build_kernel_as("release", ships, ships));
    let spec = LINUX.iter().find(|spec| spec.name == "lines").unwrap();
    let cpus: u32 = std::env::var("CPUS").map_or(2, |n| n.parse().unwrap());
    for _ in 0..std::env::var("RUNS").map_or(8, |n| n.parse().unwrap()) {
        let machine = Machine::builder(kernel.clone()).cpus(cpus);
        let machine = machine.start(Duration::from_secs(20)).unwrap();
        let what = LaunchSpec {
            stdout: Stdio::Piped,
            ..launch(spec, &[])
        };
        let mut buffer = vec![0; 64 << 10];
        let start = Instant::now();
        let mut running = machine.run(what).unwrap();
        let mut out = running.take_stdout().unwrap();
        let mut reads = 0;
        while out.read(&mut buffer).unwrap() > 0 {
            reads += 1
        }
        running.wait().unwrap();
        let took = start.elapsed();
        let counts = machine.shutdown_counted(Duration::ZERO).unwrap();
        let n = |what: Count| counts.kernel[what as usize];
        println!(
            "{:.3} s, requests {}, kernel's doorbells {}, trips {}, replies {}, switches {}, wakes {}, flushes {}, stops {}, reads {reads}",
            took.as_secs_f64(),
            n(Count::Request),
            n(Count::Doorbell),
            counts.doorbells,
            n(Count::Reply),
            n(Count::Switch),
            n(Count::Wake),
            n(Count::Flush),
            counts.stops
        );
    }
}
