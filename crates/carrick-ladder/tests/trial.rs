//! Never lands: what `orphans` costs on our own arm64 CPU, and whether anybody waits.
#![allow(clippy::all, clippy::pedantic, clippy::disallowed_methods)]
use carrick::{Machine, System};
use carrick_bare::build_kernel;
use carrick_ladder::{programs::Case, run::launch_case};
use carrick_wire::Count;
use std::{collections::BTreeMap, fs, process::Command, sync::mpsc::channel, thread, time::{Duration, Instant}};

const NAMES: [&str; 20] = ["call", "unknown", "fault", "switch", "wake", "request", "doorbell", "reply", "flush", "pagecopied",
    "frameout", "frameback", "pieceout", "pieceback", "stackout", "stackback", "copy", "frameunused", "", ""];

/// User and system time of each thread that has used any, in hundredths of a second.
fn threads() -> String {
    let mut all = Vec::new();
    for one in fs::read_dir("/proc/self/task").unwrap().flatten() {
        let Ok(stat) = fs::read_to_string(one.path().join("stat")) else { continue };
        let (name, rest) = stat.rsplit_once(')').unwrap();
        let f: Vec<&str> = rest.split_whitespace().collect();
        let (u, s): (u64, u64) = (f[11].parse().unwrap(), f[12].parse().unwrap());
        if u + s > 5 {
            all.push(format!("{} {u}+{s}", name.split_once('(').unwrap().1));
        }
    }
    all.sort();
    all.join(", ")
}
fn machine(kernel: &[u8], cpus: usize) -> Machine {
    let system = System::from_kernel_file(kernel.to_vec());
    Machine::builder(system).cpus(cpus.try_into().unwrap()).memory(128 << 20).start(Duration::from_secs(20)).unwrap()
}
fn measured(kernel: &[u8], name: &'static str, cpus: usize) {
    let machine = machine(kernel, cpus);
    let begin = Instant::now();
    let running = machine.run(launch_case(&Case::plain(name))).unwrap();
    println!("== {name} with {cpus} CPUs");
    thread::scope(|all| {
        let (over, ended) = channel::<()>();
        let (machine, running) = (&machine, &running);
        let watcher = all.spawn(move || {
            let (mut next, mut last) = (0, 0.0);
            loop {
                let end = ended.recv_timeout(Duration::from_millis(2)).is_err_and(|e| e == std::sync::mpsc::RecvTimeoutError::Disconnected);
                let rounds = machine.count_so_far(Count::StackOut) / 162;
                if rounds >= next || end {
                    let now = begin.elapsed().as_secs_f64();
                    println!("round {rounds:3} at {now:6.2} s, +{:5.2}   {}", now - last, threads());
                    last = now;
                    next += 10;
                }
                if end { return }
                if begin.elapsed() > Duration::from_secs(90) {
                    println!("STUCK? {:?}", machine.give_up());
                    return;
                }
            }
        });
        let end = running.wait();
        println!("ends: {end:?}");
        drop(over);
        watcher.join().unwrap();
    });
    let counts = machine.counts();
    let said: Vec<_> = counts.iter().zip(NAMES).map(|(n, name)| format!("{name} {n}")).collect();
    println!("{}", said.join(", "));
    println!("{:?}", machine.shutdown_counted(Duration::ZERO).is_ok());
}
fn symbols(kernel: &[u8]) -> BTreeMap<u64, String> {
    fs::write("/tmp/trial-kernel", kernel).unwrap();
    let out = Command::new("nm").args(["-C", "/tmp/trial-kernel"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let all = text.lines().filter_map(|line| {
        let mut parts = line.splitn(3, ' ');
        Some((u64::from_str_radix(parts.next()?, 16).ok()?, parts.nth(1)?.to_owned()))
    });
    let all: BTreeMap<_, _> = all.collect();
    println!("{} symbols, {:?} to {:?}", all.len(), all.iter().next(), all.iter().next_back());
    all
}
fn samples(kernel: &[u8], name: &'static str) {
    let symbols = symbols(kernel);
    let of = |at: u64| symbols.range(..=at).next_back().map_or(format!("{at:#x}"), |(b, n)| if at < 1 << 40 { "a program".into() } else { format!("{n}+{:#x}", at - b) });
    let (mut where_, mut both) = (BTreeMap::<String, u32>::new(), Vec::new());
    for i in 0..40u64 {
        let machine = machine(kernel, 2);
        let running = machine.run(launch_case(&Case::plain(name))).unwrap();
        thread::sleep(Duration::from_millis(500 + 97 * i));
        let text = machine.give_up().to_string();
        drop(running);
        let mut pair = Vec::new();
        for cpu in text.split("cpu ").skip(1) {
            let reg = |r: &str| cpu.split_whitespace().find_map(|w| w.strip_prefix(r)).and_then(|w| u64::from_str_radix(w.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
            let (pc, lr) = (of(reg("PC=")), of(reg("X30=")));
            *where_.entry(pc.rsplit_once('+').map_or(pc.clone(), |x| x.0.to_owned())).or_default() += 1;
            pair.push(format!("{pc} (from {lr})"));
        }
        both.push(pair.join("  |  "));
    }
    let mut sorted: Vec<_> = where_.into_iter().collect();
    sorted.sort_by_key(|x| std::cmp::Reverse(x.1));
    println!("== where the CPUs were");
    for (name, n) in sorted { println!("{n:4} {name}") }
    println!("== each time");
    for line in both { println!("{line}") }
}
#[test]
fn trial() {
    carrick_bare::alone(Duration::from_secs(540), || {
        let kernel = build_kernel("carrick-ladder", "kernel-test");
        measured(&kernel, "orphans", 2);
        measured(&kernel, "orphans", 2);
        measured(&kernel, "orphans", 1);
        measured(&kernel, "inherits", 2);
        samples(&kernel, "orphans");
    });
}
