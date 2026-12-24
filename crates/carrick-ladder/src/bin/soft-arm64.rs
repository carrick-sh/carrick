//! Only in the trial: storms on two trees, by turns on one machine.
use std::{path::Path, process::Command, time::{Duration, Instant}};

fn sh(dir: &Path, line: &str) {
    let done = Command::new("sh").args(["-ec", line]).current_dir(dir).status().unwrap();
    assert!(done.success(), "{line}");
}
fn main() {
    let begin = Instant::now();
    let here = std::env::current_dir().unwrap();
    let here = here.ancestors().find(|dir| dir.join("Cargo.lock").exists()).unwrap();
    let trees = [("before", "b860528023e093b7c650790f573769934a5aea06"), ("merge", "a648d7820054dbe463ad8fac544900a13a0d786f")];
    let trees = trees.map(|(name, commit)| {
        sh(here, &format!("git fetch -q --depth 1 https://github.com/carrick-sh/carrick {commit}; git worktree add -q --detach ../{name} {commit}"));
        let tree = here.parent().unwrap().join(name);
        sh(&tree, &format!("git apply {}/trial.patch; cargo test -q --locked -p carrick-ladder --test line -- --exact the_first_line", here.display()));
        (name, tree)
    });
    println!("built after {:?}", begin.elapsed());
    for n in 0..12 {
        if begin.elapsed() > Duration::from_secs(500) {
            break;
        }
        let (name, tree) = &trees[(n + n / 2) % 2];
        let mut cargo = Command::new("cargo");
        cargo.args(["test", "--locked", "-p", "carrick-ladder", "--test", "line", "--"]);
        cargo.args(["--exact", "a_storm_on_more_cpus_than_the_host_has", "--nocapture"]);
        let end = cargo.current_dir(tree).env("STORM", "20").output().unwrap();
        for text in [end.stdout, end.stderr] {
            for line in String::from_utf8_lossy(&text).lines() {
                if ["STORM", "SEEN", "panicked", "still waiting", "test result"].iter().any(|word| line.contains(word)) {
                    println!("TRIAL {n} {name} {line}");
                }
            }
        }
    }
}
