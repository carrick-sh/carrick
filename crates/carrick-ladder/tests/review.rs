#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use carrick::{LaunchSpec, Machine, Stdio, System};
use carrick_bare::{HangLimit, build_kernel};
use carrick_linux::Program;
use std::{ffi::CString, time::{Duration, Instant}};
#[test]
fn review() {
    let kernel = if std::env::var("RP_SHIPS").is_ok() { carrick_bare::build_kernel_as("release", "carrick-kernel-linux", "carrick-kernel-linux") } else { build_kernel("carrick-ladder", "kernel-test") };
    carrick_bare::alone(HangLimit::secs(280), move || {
        let env = |name: &str| std::env::var(name).expect(name);
        let file = std::fs::read(env("RP_FILE")).unwrap();
        let cpus: u32 = env("RP_CPUS").parse().unwrap();
        for line in env("RP_ARGS").split(';') {
            let machine = Machine::builder(System::from_kernel_file(kernel.clone())).cpus(cpus).memory(std::env::var("RP_MEM").map_or(2 << 30, |m| m.parse::<u64>().unwrap() << 20));
            let machine = machine.start(Duration::from_secs(20)).expect("a machine");
            let args = std::iter::once("/rp").chain(line.split(' ')).map(|a| CString::new(a).unwrap()).collect();
            let spec = LaunchSpec {
                stdout: Stdio::Captured { most: 64 << 20 },
                stderr: Stdio::Captured { most: 1 << 20 },
                ..Program { path: c"/rp".into(), file: file.clone(), args, ..Program::default() }.into()
            };
            let since = Instant::now();
            let got = match { let running = machine.run(spec).expect("a launch"); if let Ok(ms) = std::env::var("RP_KILL") { std::thread::sleep(Duration::from_millis(ms.parse().unwrap())); running.kill().expect("the kernel answers"); } running }.wait_with_output() { Ok(got) => got, Err(why) => { eprintln!("RP FAILS cpus {cpus} {line:?}: {}", format!("{why:?}").chars().take(260).collect::<String>()); continue } };
            let took = since.elapsed();
            machine.shutdown_counted(Duration::ZERO).expect("halts");
            eprintln!("RP {cpus} CPUs {line}: {:?} {:?} {} ms: {}", got.end.how, got.end.code, took.as_millis(), String::from_utf8_lossy(&got.stdout.bytes).trim());
        }
    })
}
