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
        let (check, line) = (std::env::var("CHECK").is_ok(), b"a short line of output\n");
        let mut total = 0;
        loop {
            let n = out.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            if check {
                let right = (total..)
                    .zip(&buffer[..n])
                    .all(|(at, byte)| line[at % 23] == *byte);
                assert!(right, "wrong bytes after {total}");
            }
            total += n;
            reads += 1
        }
        assert_eq!(total, 4_000_000 * 23, "all of it");
        running.wait().unwrap();
        let took = start.elapsed();
        let counts = machine.shutdown_counted(Duration::ZERO).unwrap();
        let n = |what: Count| counts.kernel[what as usize];
        println!(
            "bytes in a send (one line, <100, <1000, <10000, more; one line and nothing waiting): {:?}",
            carrick::reactor::SIZES
                .iter()
                .map(|n| n.swap(0, std::sync::atomic::Ordering::Relaxed))
                .collect::<Vec<_>>()
        );
        println!(
            "waiting at the answer (0, <100, <1000, <10000, more): {:?}; again {}; writes from idle {}",
            carrick::reactor::SPIKE
                .iter()
                .map(|n| n.swap(0, std::sync::atomic::Ordering::Relaxed))
                .collect::<Vec<_>>(),
            n(Count::UnknownCall),
            n(Count::Request) - n(Count::UnknownCall),
        );
        println!(
            "spared {}; found more {}; {:.3} s, requests {}, kernel's doorbells {}, trips {}, replies {}, switches {}, wakes {}, flushes {}, stops {}, reads {reads}",
            carrick::link::SPARED.swap(0, std::sync::atomic::Ordering::Relaxed),
            carrick::reactor::AGAIN.swap(0, std::sync::atomic::Ordering::Relaxed),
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
/// x86-64 only: `spike/cycles.rs` says on its standard error what each of its writes cost, in cycles.
/// `STDOUT=null` or `captured` instead of a pipe. Real Linux beside it: `tests/spike/cycles.x86_64 | cat > /dev/null`
#[test]
#[ignore = "a spike"]
fn cycles() {
    let ships = "carrick-kernel-linux";
    let kernel = System::from_kernel_file(build_kernel_as("release", ships, ships));
    let file = include_bytes!("spike/cycles.x86_64").to_vec();
    let cpus: u32 = std::env::var("CPUS").map_or(2, |n| n.parse().unwrap());
    let machine = Machine::builder(kernel).cpus(cpus);
    let machine = machine.start(Duration::from_secs(20)).unwrap();
    let what = LaunchSpec {
        stdout: match std::env::var("STDOUT").as_deref() {
            Ok("captured") => Stdio::Captured { most: 1 << 27 },
            Ok("null") => Stdio::Null,
            _ => Stdio::Piped,
        },
        stderr: Stdio::Captured { most: 1 << 20 },
        ..carrick_ladder::run::launch_file(file, "cycles", &[])
    };
    let mut running = machine.run(what).unwrap();
    if let Some(mut out) = running.take_stdout() {
        let mut buffer = vec![0; 64 << 10];
        while out.read(&mut buffer).unwrap() > 0 {}
    }
    let output = running.wait_with_output().unwrap();
    let counts = machine.shutdown_counted(Duration::ZERO).unwrap();
    println!(
        "{}trips {}, switches {}",
        String::from_utf8_lossy(&output.stderr.bytes),
        counts.doorbells,
        counts.kernel[Count::Switch as usize]
    );
}
