//! Scratch, never to land: one line of Debian's shell on carrick alone, so that a trace can lie on it.
//! `sort-trace TIMES CPUS:LINE...`. `/lines` in the image is `seq 1 4000000 | rev`. A kernel built with `ZZ_COUNTS=1` also counts.
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{early, images::Official, packed, programs::TargetArch};
use carrick_linux::{About, Container, Contents, Gid, Image, Mode, TreePath, Uid, WallTime};
use carrick_wire::{Count, LOCK_NAMES, SPENT_ON};
use std::time::{Duration, Instant};

fn lines() -> Vec<u8> {
    // The file of `debian-sort`.
    if std::env::var_os("BIG").is_some() {
        return carrick_ladder::lines::in_no_order().to_vec();
    }
    let mut all = Vec::new();
    for n in 1..=4_000_000u32 {
        all.extend(n.to_string().bytes().rev());
        all.push(b'\n');
    }
    all
}
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let times: usize = args[0].parse().unwrap();
    let arch = TargetArch::host().unwrap();
    let ships = "carrick-kernel-linux";
    let kernel = System::from_kernel_file(build_kernel_as("release", ships, ships));
    let (mut packer, _) = packed::tree(early::Image::Official(Official::Debian), arch).unwrap();
    let about = About {
        user: Uid(0),
        group: Gid(0),
        mode: Mode(0o644),
        modified: WallTime(0),
    };
    packer
        .file(
            &TreePath::new("/lines").unwrap(),
            about,
            Contents::Here(lines()),
        )
        .unwrap();
    let image = Image::of(packer).unwrap();
    eprintln!("ready");
    std::thread::sleep(Duration::from_millis(
        std::env::var("LATER").map_or(0, |ms| ms.parse().unwrap()),
    ));
    for row in &args[1..] {
        let (cpus, line) = row.split_once(':').unwrap();
        let cpus: u32 = cpus.parse().unwrap();
        let mut all = Vec::new();
        let mut beside = Vec::new();
        for _ in 0..times {
            let machine = Machine::builder(kernel.clone())
                .cpus(cpus)
                .memory(1 << 30)
                .start(Duration::from_secs(120))
                .expect("a machine");
            let spec = Container::new(image.clone())
                .command(["/bin/sh", "-c", line])
                .launch()
                .unwrap();
            let spec = LaunchSpec {
                stdout: Stdio::Piped,
                stderr: Stdio::Piped,
                ..spec
            };
            let (hz, from) = (machine.lock_stats(), machine.counts());
            let start = Instant::now();
            let output = machine
                .run(spec)
                .and_then(Running::wait_with_output)
                .expect("it runs");
            let took = start.elapsed();
            all.push(took);
            // `BESIDE` names a container of the same image. It has its turn after each of carrick's, on as many CPUs.
            if let Ok(name) = std::env::var("BESIDE") {
                let timed = format!(
                    "TIMEFORMAT=%R; time taskset -c 0-{} sh -c '{line}'",
                    cpus - 1
                );
                let said = std::process::Command::new("docker")
                    .args(["exec", &name, "bash", "-c", &timed])
                    .output()
                    .unwrap();
                let said = String::from_utf8(said.stderr).unwrap();
                beside.push(Duration::from_secs_f64(said.trim().parse().unwrap()));
            }
            println!(
                "{took:.3?} {:?} {}{}",
                output.end,
                String::from_utf8_lossy(&output.stdout.bytes).trim(),
                String::from_utf8_lossy(&output.stderr.bytes)
            );
            let (to, stats) = (machine.counts(), machine.lock_stats());
            if stats
                .1
                .iter()
                .all(|cpu| cpu.spent.iter().all(|(ticks, _)| *ticks == 0))
            {
                continue;
            }
            let n = |what: Count| to[what as usize] - from[what as usize];
            println!(
                "faults {} calls {} switches {} wakes {} flushes {} frames {} copied {} requests {} unknown {}",
                n(Count::Fault),
                n(Count::Call),
                n(Count::Switch),
                n(Count::Wake),
                n(Count::Flush),
                n(Count::FrameOut),
                n(Count::PageCopied),
                n(Count::Request),
                n(Count::UnknownCall)
            );
            let ms = |ticks: u64| ticks as f64 * 1e3 / stats.0 as f64;
            let _ = hz;
            let row = |name: String, each: Vec<(u64, u64)>| {
                let (sum, times) = each
                    .iter()
                    .fold((0, 0), |all, one| (all.0 + one.0, all.1 + one.1));
                if ms(sum) < 0.5 {
                    return;
                }
                let each: Vec<_> = each
                    .iter()
                    .map(|one| format!("{:7.1}", ms(one.0)))
                    .collect();
                println!(
                    "  {name:<30} {:8.1} ms {times:9} times | {}",
                    ms(sum),
                    each.join(" ")
                );
            };
            for at in 0..512 {
                let name = SPENT_ON.get(at).map_or_else(
                    || format!("call {}", at - 16.min(at)),
                    |name| (*name).to_owned(),
                );
                row(name, stats.1.iter().map(|cpu| cpu.spent[at]).collect());
            }
            for (at, name) in LOCK_NAMES.iter().enumerate() {
                row(
                    format!("waits for {name}"),
                    stats
                        .1
                        .iter()
                        .map(|cpu| (cpu.locks[at].wait_ticks, cpu.locks[at].holds))
                        .collect(),
                );
                row(
                    format!("holds {name}"),
                    stats
                        .1
                        .iter()
                        .map(|cpu| (cpu.locks[at].hold_ticks, cpu.locks[at].holds))
                        .collect(),
                );
            }
            row(
                "clears".into(),
                stats
                    .1
                    .iter()
                    .map(|cpu| (cpu.clear_ticks, cpu.clear_count))
                    .collect(),
            );
            row(
                "in Space::resolve".into(),
                stats
                    .1
                    .iter()
                    .map(|cpu| (cpu.fault_ticks, cpu.fault_count))
                    .collect(),
            );
            row(
                "waits for a flush".into(),
                stats
                    .1
                    .iter()
                    .map(|cpu| (cpu.flush_ticks, cpu.flush_count))
                    .collect(),
            );
        }
        all.sort();
        beside.sort();
        if !beside.is_empty() {
            println!(
                "beside {:.3?} of {times}, {:.3?} to {:.3?}: Linux, the same",
                beside[times / 2],
                beside[0],
                beside[times - 1]
            );
        }
        println!(
            "median {:.3?} of {times}, {:.3?} to {:.3?}: {cpus} CPUs, {}",
            all[times / 2],
            all[0],
            all[times - 1],
            line
        );
    }
}
