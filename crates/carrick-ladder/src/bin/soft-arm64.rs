//! Only in the trial: storms with and without two mends, by turns on one machine.
use std::{process::Command, time::{Duration, Instant}};

fn storm(spin: &str, dsb: &str) -> Command {
    let mut cargo = Command::new("cargo");
    cargo.args(["test", "--locked", "-p", "carrick-ladder", "--test", "line", "--"]);
    cargo.args(["--exact", "a_storm_on_more_cpus_than_the_host_has", "--nocapture"]);
    cargo.env("STORM", "20").env("TRIAL_SPIN", spin).env("TRIAL_DSB", dsb);
    cargo
}
fn main() {
    let begin = Instant::now();
    for n in 0.. {
        if begin.elapsed() > Duration::from_secs(480) {
            break;
        }
        let (name, spin, dsb) = [("none", "0", "0"), ("spin", "1", "0"), ("dsb ", "0", "1"), ("both", "1", "1")][(n + n / 4) % 4];
        let end = storm(spin, dsb).output().unwrap();
        for text in [end.stdout, end.stderr] {
            for line in String::from_utf8_lossy(&text).lines() {
                if ["STORM", "SEEN", "panicked", "still waiting", "error", "test result"].iter().any(|word| line.contains(word)) {
                    println!("TRIAL {n} {name} {line}");
                }
            }
        }
    }
}
