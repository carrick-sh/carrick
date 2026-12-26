//! Names each function of the kernel that takes too much of a thread's stack for itself, with its size, for x86-64 and arm64. It ends
//! with 1 if there is one. `scripts/lint.sh` runs it.
//!
//! ```sh
//! cargo run --locked -p carrick-ladder --bin large-frames                              # the kernel that ships
//! cargo run --locked -p carrick-ladder --bin large-frames -- carrick-ladder kernel-test   # another one: its package and its name
//! ```
//!
//! If it stops here: look for a large value that is made on the stack and then moved, such as the vector state or a table. Make it where it
//! stays, or keep it in the kernel's heap. A function of its own, with `#[inline(never)]`, gives its room back before its caller goes on.
use carrick_ladder::frames::{CPUS, MOST, build, frames, too_large};
use std::{env, process::ExitCode};

fn main() -> ExitCode {
    match look() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::from(2)
        }
    }
}
/// Is every function small enough?
fn look() -> Result<bool, String> {
    let args: Vec<_> = env::args().skip(1).collect();
    let (package, program) = match args.as_slice() {
        [] => ("carrick-kernel-linux", "carrick-kernel-linux"),
        [package, program] => (package.as_str(), program.as_str()),
        _ => return Err("this takes a package and the name of its kernel, or nothing".into()),
    };
    let mut good = true;
    for (cpu, file) in CPUS.into_iter().zip(build(package, program)?) {
        let name = cpu.name;
        let frames = frames(&file, cpu).map_err(|why| format!("{program}, {name}: {why}"))?;
        if let Some(largest) = frames.first() {
            let (all, bytes) = (frames.len(), largest.bytes);
            println!("{program}, {name}: the largest of {all} frames has {bytes} bytes of {MOST}");
        }
        for frame in too_large(&frames) {
            good = false;
            let (bytes, function) = (frame.bytes, &frame.name);
            eprintln!(
                "{program}, {name}: {function} takes {bytes} bytes of the stack, and may take {MOST}"
            );
        }
    }
    Ok(good)
}
