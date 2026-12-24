//! A spike: how long `kill(-1)` keeps another CPU waiting. Not for review. The program is `spike/hold.rs`, and it's built already.
//!
//! `cargo test --locked --release -p carrick-ladder --test hold -- --nocapture` prints a line `MEASURED` for each of eight cases.
//! `RUNS` says how often each is measured, 41 times without it. Nothing else should run on the machine meanwhile.
//!
//! `waits` is the time that a call on the other CPU takes at most while the `kill` runs, `kill` is the call itself, and `quiet` is
//! what the other CPU sees at most without a `kill`.
use carrick::{Machine, System};
use carrick_ladder::run::launch_file;
use carrick_wire::Count;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(1500);

fn tsc_hertz() -> f64 {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: it only reads the counter.
        let now = || unsafe { std::arch::x86_64::_rdtsc() };
        let (from, begin) = (now(), std::time::Instant::now());
        std::thread::sleep(Duration::from_millis(200));
        (now() - from) as f64 / begin.elapsed().as_secs_f64()
    }
    #[cfg(not(target_arch = "x86_64"))]
    0.0
}
#[test]
fn hold() {
    carrick_bare::alone(LIMIT, || {
        let kernel = carrick_bare::build_kernel_as(
            "release",
            "carrick-kernel-linux",
            "carrick-kernel-linux",
        );
        let arch = std::env::consts::ARCH;
        let arch = if arch == "x86_64" {
            "x86_64"
        } else {
            "aarch64"
        };
        let file = std::fs::read(format!("{}/spike/hold.{arch}", env!("CARGO_MANIFEST_DIR")));
        let file = file.expect("build it first");
        let sizes = std::env::var("MEMBERS").unwrap_or("2000".into());
        for members in sizes.split(',') {
            for (signal, name) in [
                ("0", "only the walk"),
                ("9", "SIGKILL"),
                ("15", "SIGTERM"),
                ("3", "SIGQUIT"),
            ] {
                for (ready, how) in [("0", "all asleep"), ("1", "all wait for a CPU")] {
                    let machine = Machine::builder(System::from_kernel_file(kernel.clone()))
                        .cpus(2)
                        .memory(1 << 30);
                    let machine = machine.start(LIMIT / 2).expect("a machine");
                    let runs = std::env::var("RUNS").unwrap_or("41".into());
                    let running = machine
                        .run(launch_file(
                            file.clone(),
                            "hold",
                            &[members, signal, ready, &runs],
                        ))
                        .expect("a launch");
                    let output = running.wait_with_output().expect("it runs");
                    let text = String::from_utf8_lossy(&output.stdout.bytes).into_owned();
                    if !text.contains("kill ") {
                        println!(
                            "SAID {:?} {text} {}",
                            output.end,
                            String::from_utf8_lossy(&output.stderr.bytes)
                        );
                    }
                    let all = |name: &str| -> Vec<f64> {
                        let mut all: Vec<f64> = text
                            .lines()
                            .filter_map(|line| line.strip_prefix(name))
                            .map(|n| n.trim().parse().unwrap())
                            .collect();
                        all.sort_by(f64::total_cmp);
                        all
                    };
                    let hertz = match all("hertz ")[0] {
                        0.0 => tsc_hertz(),
                        hertz => hertz,
                    };
                    let show = |name: &str| {
                        let all = all(name);
                        let us = |n: usize| all[n] / hertz * 1e6;
                        format!(
                            "{name}median {:.1} us, 10% {:.1}, 90% {:.1}",
                            us(all.len() / 2),
                            us(all.len() / 10),
                            us(all.len() * 9 / 10)
                        )
                    };
                    let of_it = all("of it ");
                    let counts = machine.shutdown_counted(Duration::ZERO).expect("it stops");
                    let each =
                        |count: Count| counts.kernel[count as usize] as f64 / of_it.len() as f64;
                    println!(
                        "MEASURED {members} {name}, {how}: {}; {}; {}; {}; {} to {} ended of the signal; per run {:.0} wakes, {:.0} switches, {:.0} exits; {:?}",
                        show("waits "),
                        show("kill "),
                        show("gone "),
                        show("quiet "),
                        of_it[0],
                        of_it[of_it.len() - 1],
                        each(Count::Wake),
                        each(Count::Switch),
                        counts.exits as f64 / of_it.len() as f64,
                        output.end
                    );
                }
            }
        }
    })
}
