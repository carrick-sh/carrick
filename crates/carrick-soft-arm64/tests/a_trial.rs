//! Only in the trial: how often a kill meets a fork's commit, on a real Arm machine.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]
use std::process::Command;

#[test]
fn the_family_row() {
    for rounds in ["200", "1000", "3000"] {
        let mut cargo = Command::new(env!("CARGO"));
        cargo.args(["test", "--locked", "-p", "carrick-ladder", "--test", "kernel_family", "--"]);
        cargo.args(["--exact", "a_container_ends_as_a_process_forks", "--nocapture"]);
        cargo.env("TRIAL_ROUNDS", rounds);
        let end = cargo.output().unwrap();
        for text in [end.stdout, end.stderr] {
            for line in String::from_utf8_lossy(&text).lines() {
                if ["ROUNDS", "a commit met", "panicked", "stuck"].iter().any(|word| line.contains(word)) {
                    println!("TRIAL {line}");
                }
            }
        }
    }
}
