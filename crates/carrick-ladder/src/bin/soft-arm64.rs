//! A trial: each of these planted mistakes hangs on our own arm64 CPU, and its test has to say so within its own limit.
use std::{
    process::{Command, ExitCode},
    time::Instant,
};

fn main() -> ExitCode {
    let mut lines = Vec::new();
    let mut good = true;
    for (package, file, test, plant, words) in [
        (
            "carrick-ladder",
            "line",
            "many_programs_side_by_side",
            "carrick_kernel::LooksThenClears",
            "it is still waiting for the kernel",
        ),
        (
            "carrick",
            "machine",
            "a_kernel_that_never_stops_sending",
            "carrick::RingNeverEnds",
            "it is still waiting for the kernel",
        ),
        (
            "carrick-ladder",
            "forms",
            "every_form_of_every_program::as_process_1",
            "carrick_ladder::OneNeverEnds",
            "it hasn't ended after",
        ),
    ] {
        let cargo = |more: &[&str]| {
            let mut cargo = Command::new("cargo");
            cargo.args(["test", "--locked", "-p", package, "--test", file]);
            cargo.args(more).env("CARRICK_PLANTED", plant);
            cargo.env("RUSTFLAGS", "--cfg carrick_planted -C target-feature=+lse");
            cargo.env("CARGO_TARGET_DIR", "target/planted");
            cargo
        };
        let built = cargo(&["--no-run"]).status().expect("cargo");
        assert!(built.success(), "{plant} doesn't build");
        let start = Instant::now();
        let ran = cargo(&["--", "--exact", test]).output().expect("cargo");
        let time = start.elapsed();
        let said = [ran.stdout, ran.stderr].concat();
        let said = String::from_utf8_lossy(&said);
        println!("{said}");
        let told = !ran.status.success() && said.contains(words);
        good &= told;
        lines.push(format!(
            "TRIAL {plant}: noticed={told}, {time:.1?} with the kernel's build"
        ));
        for line in said.lines().filter(|line| line.contains(words)) {
            lines.push(format!("TRIAL    {line}"));
        }
    }
    println!("\n{}", lines.join("\n"));
    ExitCode::from(u8::from(!good))
}
