//! Only in a trial: what each CPU does, and what it costs to stop them all.
#![allow(missing_docs, clippy::all, clippy::pedantic, clippy::restriction)]
use std::{
    sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    time::{Duration, Instant},
};
pub const NAMES: [&str; 6] = ["host", "comes-in", "runs", "stops", "alone", "sleeps"];
pub const HOST: u64 = 0;
pub const COMES: u64 = 1;
pub const RUNS: u64 = 2;
pub const STOPS: u64 = 3;
pub const ALONE: u64 = 4;
pub const SLEEPS: u64 = 5;
pub struct Seen {
    pub state: AtomicU64,
    pub ins: AtomicU64,
    pub sleeps: AtomicU64,
    pub ended: AtomicU64,
    pub gave: AtomicU64,
}
pub static CPUS: [Seen; 64] = [const {
    Seen { state: AtomicU64::new(0), ins: AtomicU64::new(0), sleeps: AtomicU64::new(0), ended: AtomicU64::new(0), gave: AtomicU64::new(0) }
}; 64];
pub static BLOCKS: AtomicU64 = AtomicU64::new(0);
pub static STOPPED: AtomicU64 = AtomicU64::new(0);
pub static STOPPED_FOR_WINDOW: AtomicU64 = AtomicU64::new(0);
pub static GATHER: AtomicU64 = AtomicU64::new(0);
pub static LONGEST: AtomicU64 = AtomicU64::new(0);
pub static HELD: AtomicU64 = AtomicU64::new(0);
pub static COMING: AtomicU64 = AtomicU64::new(0);
static MOST: AtomicU64 = AtomicU64::new(0);
thread_local! {
    pub static ME: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
pub fn is(cpu: usize, state: u64) {
    ME.set(cpu);
    CPUS[cpu].state.store(state, Relaxed)
}
pub fn add(to: &AtomicU64, since: Instant) -> u64 {
    let ns = since.elapsed().as_nanos() as u64;
    to.fetch_add(ns, Relaxed);
    ns
}
fn totals() -> String {
    let ms = |x: &AtomicU64| x.load(Relaxed) / 1_000_000;
    format!(
        "blocks {} stops {} (windows {}) gather {} ms (longest {} us) held {} ms, others waited to come in {} ms",
        BLOCKS.load(Relaxed), STOPPED.load(Relaxed), STOPPED_FOR_WINDOW.load(Relaxed), ms(&GATHER),
        LONGEST.load(Relaxed) / 1000, ms(&HELD), ms(&COMING)
    )
}
/// Dropped with each CPU, so the last one says it all.
pub struct Report;
impl Drop for Report {
    fn drop(&mut self) {
        if MOST.fetch_sub(1, Relaxed) == 1 {
            let each = |f: fn(&Seen) -> &AtomicU64| CPUS.iter().map(|cpu| f(cpu).load(Relaxed)).filter(|&n| n != 0).collect::<Vec<_>>();
            eprintln!("SEEN end: {}; gave way {}; programs ended on each CPU {:?}", totals(), each(|c| &c.gave).iter().sum::<u64>(), each(|c| &c.ended))
        }
    }
}
pub fn begin() -> Report {
    MOST.fetch_add(1, Relaxed);
    static ONCE: AtomicBool = AtomicBool::new(false);
    if !ONCE.swap(true, Relaxed) {
        std::thread::spawn(|| {
            let start = Instant::now();
            let mut last = [(0, 0, 0); 64];
            loop {
                std::thread::sleep(Duration::from_secs(3));
                let cpus = MOST.load(Relaxed) as usize;
                let mut line = String::new();
                for (cpu, last) in CPUS.iter().zip(&mut last).take(cpus) {
                    let now = (cpu.ins.load(Relaxed), cpu.sleeps.load(Relaxed), cpu.ended.load(Relaxed));
                    let state = NAMES[cpu.state.load(Relaxed) as usize];
                    let still = if now == *last && state != "sleeps" { " STANDS" } else { "" };
                    line += &format!(" [{state} +{} z{} p{}{still}]", now.0 - last.0, now.1 - last.1, now.2 - last.2);
                    *last = now;
                }
                eprintln!("SEEN {:.0}s:{line} {}", start.elapsed().as_secs_f32(), totals());
            }
        });
    }
    Report
}

pub fn on(name: &str) -> bool {
    std::env::var(name).as_deref() != Ok("0")
}
pub static SPIN: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| on("TRIAL_SPIN"));
pub static DSB: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| on("TRIAL_DSB"));
