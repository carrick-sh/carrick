//! Names each function of the kernel that takes too much of a thread's stack for itself, with its size, for x86-64 and arm64. It ends
//! with 1 if there is one. `scripts/lint.sh` runs it.
//!
//! And for some ways through the kernel it adds up all frames, such as those of a fork. If that's too much, it names each of them (#6012).
//!
//! ```sh
//! cargo run --locked -p carrick-frames --bin large-frames                              # the kernel that ships
//! cargo run --locked -p carrick-frames --bin large-frames -- with-mistakes             # the tests' own, with the planted mistakes, for both CPUs
//! cargo run --locked -p carrick-frames --bin large-frames -- carrick-ladder kernel-test   # another one: its package and its name
//! ```
//!
//! If it stops here: look for a large value that is made on the stack and then moved, such as the vector state or a table. Make it where it
//! stays, or keep it in the kernel's heap. A function of its own, with `#[inline(never)]`, gives its room back before its caller goes on.
use carrick_frames::{
    Build, build, frames,
    ways::{Calls, WAYS},
};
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
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    // Another kernel may have none of these ways.
    let is_ours = args.len() < 2;
    let (how, package, program) = match args[..] {
        [] => (Build::Ships, "carrick-kernel-linux", "carrick-kernel-linux"),
        ["with-mistakes"] => (Build::WithMistakes, "carrick-ladder", "kernel-test"),
        [package, program] => (Build::Ships, package, program),
        _ => {
            let takes =
                "this takes a package and the name of its kernel, `with-mistakes`, or nothing";
            return Err(takes.into());
        }
    };
    let most = how.most();
    let mut good = true;
    for (cpu, file) in build(how, package, program)? {
        let name = cpu.name;
        let frames = frames(&file, cpu).map_err(|why| format!("{program}, {name}: {why}"))?;
        if let Some(largest) = how.that_count(&frames).next() {
            let (all, bytes) = (frames.len(), largest.bytes);
            println!(
                "{program}, {name}: the largest of {all} frames has {bytes} bytes, and {most} are allowed"
            );
        }
        for frame in how.too_large(&frames) {
            good = false;
            let (bytes, function) = (frame.bytes, &frame.name);
            eprintln!(
                "{program}, {name}: {function} takes {bytes} bytes of the stack, and may take {most}"
            );
        }
        if !is_ours {
            continue;
        }
        let calls = Calls::of(&file, cpu).map_err(|why| format!("{program}, {name}: {why}"))?;
        for way in WAYS {
            let depth = calls
                .deepest(way)
                .map_err(|why| format!("{program}, {name}: {why}"))?;
            let (what, until, bytes, most) = (way.what, way.until, depth.bytes, way.most(how, cpu));
            println!(
                "{program}, {name}: {what} has {bytes} bytes in its frames until {until}, and {most} are allowed"
            );
            if bytes <= most {
                continue;
            }
            good = false;
            eprintln!(
                "{program}, {name}: {what} takes {bytes} bytes of the stack, and may take {most}:"
            );
            for (bytes, function) in &depth.steps {
                eprintln!("{bytes:7} {function}")
            }
        }
    }
    Ok(good)
}
