//! Lists every type that a kernel takes from a pool or a list — its size, heap block, and slack —
//! for both x86-64 and arm64, in both the shipped and planted builds, and fails if any guarded type
//! grows into the next block.
//!
//! ```sh
//! cargo run --locked -p carrick-frames --bin object-sizes                 # shipped kernel, both CPUs
//! cargo run --locked -p carrick-frames --bin object-sizes -- with-mistakes # planted kernel, both CPUs
//! cargo run --locked -p carrick-frames --bin object-sizes -- all           # both shipped and planted
//! ```
use carrick_frames::{
    Build,
    objects::{GUARDED, Violation, check_guards, measure},
};
use std::{env, process::ExitCode};

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<bool, String> {
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let runs: Vec<(Build, &str, &str, &str)> = match args[..] {
        [] => vec![(
            Build::Ships,
            "carrick-kernel-linux",
            "carrick-kernel-linux",
            "shipped",
        )],
        ["with-mistakes"] => vec![(
            Build::WithMistakes,
            "carrick-ladder",
            "kernel-test",
            "planted",
        )],
        ["all"] => vec![
            (
                Build::Ships,
                "carrick-kernel-linux",
                "carrick-kernel-linux",
                "shipped",
            ),
            (
                Build::WithMistakes,
                "carrick-ladder",
                "kernel-test",
                "planted",
            ),
        ],
        _ => {
            return Err("expected nothing, `with-mistakes`, or `all`".to_owned());
        }
    };

    let mut ok = true;
    for (how, package, program, label) in runs {
        for (cpu, objects) in measure(how, package, program)? {
            println!(
                "=== {program} ({label}, {}): {} types ===",
                cpu.name,
                objects.len()
            );
            println!(
                "{:<7} {:>6} {:>6} {:>6}  TYPE",
                "KIND", "BYTES", "BLOCK", "LEFT"
            );
            for obj in &objects {
                println!(
                    "{:<7} {:>6} {:>6} {:>6}  {}",
                    obj.kind.label(),
                    obj.bytes,
                    obj.block,
                    obj.left,
                    obj.name
                );
            }
            for v in check_guards(&objects, GUARDED, cpu) {
                ok = false;
                match v {
                    Violation::TooLarge {
                        name,
                        bytes,
                        block,
                        max_block,
                        ..
                    } => {
                        eprintln!(
                            "{program} ({label}, {}): {name} is {bytes} B -> block {block} B (limit {max_block} B)",
                            cpu.name
                        );
                    }
                    Violation::Missing { needle } => {
                        eprintln!(
                            "{program} ({label}, {}): guarded type matching `{needle}` was not found",
                            cpu.name
                        );
                    }
                }
            }
        }
    }
    Ok(ok)
}
