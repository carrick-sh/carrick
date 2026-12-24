//! Throwaway: how often does `storm` hang?
use carrick::{Machine, System};
use carrick_bare::build_kernel;
use carrick_ladder::{programs::Case, run::launch};
use std::{sync::LazyLock, sync::mpsc::channel, thread, time::Duration};
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
#[test]
fn trial() {
    let n: u32 = std::env::var("N").unwrap().parse().unwrap();
    let cpus: u32 = std::env::var("CPUS").unwrap().parse().unwrap();
    let file = KERNEL.clone();
    let machine = Machine::builder(System::from_kernel_file(file))
        .cpus(cpus)
        .memory(256 << 20)
        .start(Duration::from_secs(10))
        .unwrap();
    let name: &'static str = Box::leak(std::env::var("CASE").unwrap().into_boxed_str());
    let case = Case::plain(name);
    let mut hung = 0;
    let mut failed = 0;
    let mut first: Option<Vec<u8>> = None;
    let mut other = 0;
    let native: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(format!("native/x86_64/{name}.json")).unwrap(),
    )
    .unwrap();
    let want = native["stdout"].as_str().unwrap_or("").as_bytes().to_vec();
    let _ = first.insert(want);
    for run in 0..n {
        let running = machine.run(launch(case.spec(), case.args)).unwrap();
        let (tell, hear) = channel();
        let ended = thread::scope(|s| {
            let r = &running;
            s.spawn(move || tell.send(r.wait().map(drop)));
            let ok = hear.recv_timeout(Duration::from_secs(120)).is_ok();
            if !ok {
                let a = machine.counts();
                thread::sleep(Duration::from_secs(1));
                let b = machine.counts();
                let d = |c: carrick_wire::Count| b[c as usize] - a[c as usize];
                use carrick_wire::Count::*;
                println!(
                    "in 1 s: calls {} unknown {} switches {} faults {} wakes {}",
                    d(Call),
                    d(UnknownCall),
                    d(Switch),
                    d(Fault),
                    d(Wake)
                );
                println!("{:?}", machine.clone().give_up());
                std::process::exit(3);
            }
            ok
        });
        let out = running.wait_with_output().unwrap();
        if out.end.code != 0 {
            failed += 1;
            println!(
                "run {run} FAILED, {:?} {}",
                out.end,
                format_args!("{:?}", out.stderr)
            );
        }
        if first.as_ref() != Some(&out.stdout.bytes) {
            other += 1;
            let (a, b) = (
                String::from_utf8_lossy(first.as_ref().unwrap()).into_owned(),
                String::from_utf8_lossy(&out.stdout.bytes).into_owned(),
            );
            for (a, b) in a.lines().zip(b.lines()) {
                if a != b {
                    println!("run {run} linux {a:?} here {b:?}")
                }
            }
        }
        if !ended {
            hung += 1;
            println!("run {run} hung: {:?}", out.end);
        }
    }
    println!("{hung} hung, {failed} wrong, {other} not as on Linux, of {n} on {cpus} CPUs");
}
