//! Only in the trial: how long a storm takes on a real Arm machine.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]
use std::process::Command;

#[test]
fn storms() {
    for cpus in ["20", "4", "20", "8", "20", "20", "4", "20", "8", "20", "20", "20", "20"] {
        let mut cargo = Command::new(env!("CARGO"));
        cargo.args(["test", "--locked", "-p", "carrick-ladder", "--test", "line", "--"]);
        cargo.args(["--exact", "a_storm_on_more_cpus_than_the_host_has", "--nocapture"]);
        cargo.env("STORM", cpus);
        let end = cargo.output().unwrap();
        for text in [end.stdout, end.stderr] {
            for line in String::from_utf8_lossy(&text).lines() {
                if ["STORM", "panicked", "still waiting", "test result"].iter().any(|word| line.contains(word)) {
                    println!("TRIAL {line}");
                }
            }
        }
    }
}
