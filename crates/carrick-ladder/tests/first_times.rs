//! A spike for 1.6b, and not to land: how long do `calls` and `lines` take on carrick as it ships?
//!
//!   HOW=inherit RUN=calls,lines cargo test --release -p carrick-ladder --test first_times -- --nocapture --ignored | cat > /dev/null
//!   HOW=captured, without the `| cat`, for the same with `Stdio::Captured`
//!
//! Real Linux beside it: time (crates/carrick-ladder/programs/lines.x86_64 | cat > /dev/null)
use carrick::{LaunchSpec, Machine, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::programs::{LINUX, TargetArch, committed_bytes};
use carrick_linux::Program;
use std::time::{Duration, Instant};
#[test]
#[ignore = "a spike"]
fn spike() {
    let ships = "carrick-kernel-linux";
    let kernel = build_kernel_as("release", ships, ships);
    for name in std::env::var("RUN").unwrap().split(",") {
        let spec = LINUX.iter().find(|s| s.name == name).unwrap();
        let file = committed_bytes(spec, TargetArch::host().unwrap()).unwrap();
        let t0 = Instant::now();
        let machine = Machine::builder(System::from_kernel_file(kernel.clone()))
            .cpus(2)
            .memory(256 << 20)
            .start(Duration::from_secs(10))
            .unwrap();
        let up = t0.elapsed();
        let t = Instant::now();
        let how = if std::env::var("HOW").as_deref() == Ok("inherit") {
            Stdio::Inherit
        } else {
            Stdio::Captured { most: 1 << 27 }
        };
        let out = machine
            .run(LaunchSpec {
                stdout: how,
                stderr: Stdio::Captured { most: 1 << 20 },
                ..Program {
                    file,
                    args: vec![c"x".into()],
                    env: vec![],
                }
                .into()
            })
            .unwrap()
            .wait_with_output()
            .unwrap();
        let took = t.elapsed();
        let counts = machine.shutdown_counted(Duration::ZERO).unwrap();
        eprintln!(
            "{name}: up {up:?}, ran {took:?}, {:?}, {} bytes, cut {}, {counts:?}",
            out.end,
            out.stdout.bytes.len(),
            out.stdout.cut
        );
    }
}
