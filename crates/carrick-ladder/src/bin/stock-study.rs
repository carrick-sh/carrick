//! Only for the study of #4821, never for `main`: `stock-study TURNS [quick]`.
//!
//! A CPU of the guest that has nothing to do touches free frames ahead, until a stock of them lies ready. Three questions:
//! 1. How large must the stock be for a program that touches 64 or 512 MiB at once, with 2 CPUs and with 4?
//! 2. What does it cost the host, in memory and in CPU time, and does a machine start later for it?
//! 3. Can one trip into the machine cover more than one page of the host, if the host makes the memory in another way?
//!
//! Every measurement has a machine of its own. All of them take turns.
#![allow(clippy::all, clippy::pedantic, clippy::disallowed_methods)]
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_linux::Program;
use carrick_machine::STUDY_HOW;
use std::{
    env,
    ffi::CString,
    sync::atomic::Ordering::SeqCst,
    thread,
    time::{Duration, Instant},
};

#[cfg(target_arch = "x86_64")]
const PROGRAM: &[u8] = include_bytes!("../../programs/touches.x86_64");
#[cfg(target_arch = "aarch64")]
const PROGRAM: &[u8] = include_bytes!("../../programs/touches.aarch64");

/// `STUDY` in carrick-mem's `src/frames.rs` has these two words, and four numbers behind them.
const MARK: [u64; 2] = [0x7374_756b_2d34_3821, 0x5374_6f63_6b21_2121];
const FRAMES_IN_A_MIB: u64 = 256;

#[derive(Clone, Copy, Debug, PartialEq)]
struct Stock {
    mib: u64,
    /// KiB for each step of the CPU that touches ahead.
    step: u64,
    /// At most so many CPUs are woken for it.
    helpers: u64,
}
const NONE: Stock = Stock {
    mib: 0,
    step: 16,
    helpers: 0,
};
fn kernel_with(file: &[u8], stock: Stock) -> System {
    let mark: Vec<u8> = MARK.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut places = file.windows(16).enumerate().filter(|(_, bytes)| *bytes == mark);
    let (at, _) = places.next().expect("the study's kernel");
    assert!(places.next().is_none(), "the mark is there once");
    let lead = 512 / 4;
    let numbers = [
        stock.mib * FRAMES_IN_A_MIB,
        stock.step / 4,
        lead,
        stock.helpers,
    ];
    let numbers: Vec<u8> = numbers.iter().flat_map(|n| n.to_le_bytes()).collect();
    let mut file = file.to_vec();
    file[at + 16..at + 48].copy_from_slice(&numbers);
    System::from_kernel_file(file)
}

/// How this process makes the machine's memory: `reserve` in carrick-machine's `src/ram.rs`.
const HOW: [(usize, &str); 7] = [
    (0, "as today, private and anonymous"),
    (1, "shared and anonymous"),
    (2, "locked before the machine hears of it"),
    (3, "locked after that"),
    (4, "hv_vm_allocate"),
    (5, "a shared memory object"),
    (6, "hv_vm_protect over all of it"),
];

#[derive(Clone, Copy, Debug, Default)]
struct Took {
    /// From the program's start to its end.
    program: f64,
    /// CPU time of this process: before the program starts, and while it runs and shortly after it.
    before: f64,
    during: f64,
    /// Memory that the host gives this process, in MiB: before the program, and after it once the machine is quiet again.
    memory_before: f64,
    memory_after: f64,
}
#[derive(Clone, Copy, Debug)]
struct Asks {
    stock: Stock,
    mib: usize,
    cpus: u32,
    how: usize,
    /// The program starts with the machine, and nothing lies ready yet. Its time is then from the machine's own start on.
    at_once: bool,
}
fn cpu_time() -> f64 {
    // SAFETY: zeros are a `rusage`, and it writes only that.
    let used = unsafe {
        let mut used: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut used);
        used
    };
    let of = |t: libc::timeval| t.tv_sec as f64 * 1e3 + t.tv_usec as f64 / 1e3;
    of(used.ru_utime) + of(used.ru_stime)
}
#[cfg(target_os = "macos")]
fn memory() -> f64 {
    // SAFETY: zeros are such a record, and it writes only that.
    let used = unsafe {
        let mut used: libc::rusage_info_v4 = std::mem::zeroed();
        let place = (&raw mut used).cast();
        assert_eq!(libc::proc_pid_rusage(libc::getpid(), libc::RUSAGE_INFO_V4, place), 0);
        used
    };
    used.ri_phys_footprint as f64 / (1 << 20) as f64
}
#[cfg(target_os = "linux")]
fn memory() -> f64 {
    let text = std::fs::read_to_string("/proc/self/statm").expect("Linux says it");
    let pages: f64 = text.split(' ').nth(1).expect("resident").parse().expect("a number");
    pages / 256.0
}
fn start(machine: &Machine, mib: usize) {
    let text = |text: &str| CString::new(text).expect("no zeros");
    let program = Program {
        path: text("/touches"),
        file: PROGRAM.to_vec(),
        brings: vec![],
        args: vec![text("touches"), text(&mib.to_string()), text("1")],
        env: vec![],
        features: Default::default(),
    };
    let spec = LaunchSpec {
        stdout: Stdio::Piped,
        ..LaunchSpec::from(program)
    };
    let output = machine.run(spec).and_then(Running::wait_with_output).expect("it runs");
    assert_eq!(output.end.code, 0, "{:?}", output.end);
}
const QUIET: Duration = Duration::from_millis(250);
fn once(kernel: &System, asks: Asks) -> Result<Took, String> {
    STUDY_HOW.store(asks.how, SeqCst);
    let mut took = Took::default();
    let (cpu, begins) = (cpu_time(), Instant::now());
    let machine = Machine::builder(kernel.clone())
        .cpus(asks.cpus)
        .memory(1 << 30)
        .start(Duration::from_secs(120));
    let machine = machine.map_err(|why| format!("{why:?}"))?;
    let mut begins = begins;
    if !asks.at_once {
        // Nobody waits for the first program that a machine runs, and the stock is there.
        start(&machine, 0);
        thread::sleep(QUIET);
        begins = Instant::now()
    }
    took.before = cpu_time() - cpu;
    took.memory_before = memory();
    let cpu = cpu_time();
    start(&machine, asks.mib);
    took.program = begins.elapsed().as_secs_f64() * 1e3;
    thread::sleep(QUIET);
    took.during = cpu_time() - cpu;
    took.memory_after = memory();
    machine.shutdown(Duration::ZERO).map_err(|why| format!("{why:?}"))?;
    Ok(took)
}
fn median(all: &[Took], of: impl Fn(&Took) -> f64) -> f64 {
    let mut all: Vec<f64> = all.iter().map(of).collect();
    all.sort_by(f64::total_cmp);
    all[all.len() / 2]
}
fn table(name: &str, file: &[u8], turns: usize, rows: &[Asks]) {
    println!("\n## {name}\n");
    println!("| stock | step | helpers | CPUs | program | memory from the host | ms | least | most | ns for 16 KiB | CPU ms before | CPU ms during | MiB before | MiB after |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    let kernels: Vec<System> = rows.iter().map(|row| kernel_with(file, row.stock)).collect();
    let mut all: Vec<Result<Vec<Took>, String>> = vec![Ok(Vec::new()); rows.len()];
    // The first turn doesn't count.
    for turn in 0..turns + 1 {
        for n in 0..rows.len() {
            let n = (n + turn) % rows.len();
            let Ok(took) = &mut all[n] else { continue };
            match once(&kernels[n], rows[n]) {
                Ok(one) if turn > 0 => took.push(one),
                Ok(_) => {}
                Err(why) => all[n] = Err(why),
            }
        }
    }
    for (row, took) in rows.iter().zip(&all) {
        let Stock { mib, step, helpers } = row.stock;
        let program = format!("{} MiB{}", row.mib, if row.at_once { ", at once" } else { "" });
        print!("| {mib} MiB | {step} KiB | {helpers} | {} | {program} | {} |", row.cpus, HOW[row.how].1);
        match took {
            Err(why) => println!(" doesn't work: {why} |"),
            Ok(took) => {
                let least = took.iter().map(|took| took.program).fold(f64::MAX, f64::min);
                let most = took.iter().map(|took| took.program).fold(0.0, f64::max);
                let ms = median(took, |took| took.program);
                let each = ms * 1e6 / (row.mib.max(1) * 64) as f64;
                println!(
                    " {ms:.2} | {least:.2} | {most:.2} | {each:.0} | {:.1} | {:.1} | {:.0} | {:.0} |",
                    median(took, |took| took.before),
                    median(took, |took| took.during),
                    median(took, |took| took.memory_before),
                    median(took, |took| took.memory_after)
                )
            }
        }
    }
}
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let turns = args.first().map_or(10, |turns| turns.parse().expect("a number"));
    let quick = args.get(1).is_some_and(|word| word == "quick");
    let file = carrick_bare::build_kernel_as("release", "carrick-kernel-linux", "carrick-kernel-linux");
    println!("{turns} turns, medians. A machine has 1 GiB.");
    let step = if cfg!(target_os = "linux") { 2048 } else { 16 };
    let row = |mib: usize, cpus: u32, stock: u64, helpers: u64| Asks {
        stock: Stock { mib: stock, step, helpers },
        mib,
        cpus,
        how: 0,
        at_once: false,
    };
    let sizes: &[u64] = if quick { &[0, 64, 512] } else { &[0, 16, 32, 64, 128, 256, 512] };
    for mib in [64, 512] {
        for cpus in [2, 4] {
            let rows: Vec<_> = sizes.iter().map(|&stock| row(mib, cpus, stock, u64::from(cpus) - 1)).collect();
            table(&format!("{mib} MiB, {cpus} CPUs"), &file, turns, &rows)
        }
    }
    let mut rows: Vec<_> = [1, 2, 3].map(|helpers| row(512, 4, 64, helpers)).to_vec();
    if !quick && step == 16 {
        rows.extend([64, 256].map(|step| Asks {
            stock: Stock { mib: 64, step, helpers: 3 },
            ..row(512, 4, 64, 3)
        }))
    }
    table("How many help, and how far each step goes", &file, turns, &rows);
    let mut rows = Vec::new();
    for mib in [0, 64, 512] {
        for stock in [0, 64, 256] {
            rows.push(Asks { at_once: true, ..row(mib, 2, stock, 1) })
        }
    }
    table("The program starts with the machine, and the time is from the machine's start on", &file, turns, &rows);
    let hows = HOW.iter().filter(|(how, _)| cfg!(target_os = "macos") || [0, 1, 2].contains(how));
    let rows: Vec<_> = hows
        .flat_map(|&(how, _)| [64, 512].map(|mib| Asks { how, stock: NONE, ..row(mib, 2, 0, 0) }))
        .collect();
    table("How the host makes the memory, without a stock", &file, turns, &rows)
}
