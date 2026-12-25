//! Only for the study of #4821, never for `main`: `first-touch-study [TURNS [MIB]]`.
//!
//! A program writes to so many MiB of new memory, in machines that differ only in what has happened to their memory before. All ways take
//! turns, each start has a machine of its own, and the times are from the program's start to its end.
#![allow(clippy::all, clippy::pedantic, clippy::disallowed_methods)]
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_linux::Program;
use carrick_machine::{STUDY, STUDY_TOUCHES};
use std::{
    env,
    ffi::CString,
    sync::atomic::{
        AtomicBool, AtomicU8, AtomicUsize,
        Ordering::{Relaxed, SeqCst},
    },
    thread,
    time::{Duration, Instant},
};

#[cfg(target_arch = "x86_64")]
const PROGRAM: &[u8] = include_bytes!("../../programs/touches.x86_64");
#[cfg(target_arch = "aarch64")]
const PROGRAM: &[u8] = include_bytes!("../../programs/touches.aarch64");

/// What the machine's memory was before.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    /// Nobody has touched it.
    New,
    /// A program of the guest has used as much.
    UsedByTheGuest,
    /// This process has written to each of its pages, on one thread, before the program starts.
    TouchedByTheHost,
    /// The same, but before the hypervisor has heard of that memory. So it could make all entries at once.
    TouchedBeforeTheMachine,
    /// A thread of this process does that, from the lowest page on. It begins together with the program.
    TheHostRunsAhead,
    /// Nobody has touched it, and two processes of the guest share the work.
    TwoAtOnce,
    /// The guest has used it, and two share the work.
    UsedAndTwoAtOnce,
    /// The guest has used it, and its kernel clears a page with `DC ZVA` instead of a word for each turn. Only arm64 differs.
    UsedAndClearedInBlocks,
}
use Way::*;
const ALL: [Way; 8] = [
    New,
    UsedByTheGuest,
    TouchedByTheHost,
    TouchedBeforeTheMachine,
    TheHostRunsAhead,
    TwoAtOnce,
    UsedAndTwoAtOnce,
    UsedAndClearedInBlocks,
];

fn page() -> usize {
    // SAFETY: it only answers.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}
/// Writes to each page of this range without a change.
fn touch(start: usize, len: usize, goes_on: &AtomicBool, done: &AtomicUsize) {
    for at in (0..len).step_by(page()) {
        if !goes_on.load(Relaxed) {
            break;
        }
        let place = std::ptr::with_exposed_provenance::<AtomicU8>(start + at);
        // SAFETY: it is in the machine's memory, or in a mapping of ours, and nobody's bytes change. The compiler mustn't know
        // the 0, or it makes a read of this.
        unsafe { (*place).fetch_or(std::hint::black_box(0), SeqCst) };
        done.store(at, Relaxed)
    }
}
fn cpu_time() -> Duration {
    // SAFETY: zeros are a `rusage`, and it writes only that.
    let used = unsafe {
        let mut used: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut used);
        used
    };
    let of =
        |t: libc::timeval| Duration::from_micros(t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64);
    of(used.ru_utime) + of(used.ru_stime)
}
fn start(machine: &Machine, mib: usize, processes: usize) -> Duration {
    let text = |text: &str| CString::new(text).expect("no zeros");
    let program = Program {
        path: text("/touches"),
        file: PROGRAM.to_vec(),
        brings: vec![],
        args: vec![
            text("touches"),
            text(&mib.to_string()),
            text(&processes.to_string()),
        ],
        env: vec![],
        features: Default::default(),
    };
    let spec = LaunchSpec {
        stdout: Stdio::Piped,
        ..LaunchSpec::from(program)
    };
    let start = Instant::now();
    let output = machine
        .run(spec)
        .and_then(Running::wait_with_output)
        .expect("it runs");
    let took = start.elapsed();
    assert_eq!(output.end.code, 0, "{:?}", output.end);
    took
}
fn once(kernel: &System, way: Way, mib: usize) -> (Duration, Duration) {
    let before = if way == TouchedBeforeTheMachine {
        (mib + 32) << 20
    } else {
        0
    };
    STUDY_TOUCHES.store(before, SeqCst);
    let machine = Machine::builder(kernel.clone())
        .cpus(2)
        .memory(1 << 30)
        .start(Duration::from_secs(120));
    let machine = machine.expect("a machine");
    let (ram, len) = *STUDY.lock().expect("nobody panics there");
    // The kernel hands out its memory from the lowest frame on. It has a few MiB itself, and the program's tables are 2 MiB for 1 GiB.
    let len = len.min((mib + 32) << 20);
    let (goes_on, done) = (AtomicBool::new(true), AtomicUsize::new(0));
    // So that nobody waits for the first program that a machine runs.
    start(&machine, 0, 1);
    match way {
        UsedByTheGuest | UsedAndTwoAtOnce | UsedAndClearedInBlocks => drop(start(&machine, mib, 1)),
        TouchedByTheHost => touch(ram, len, &goes_on, &done),
        New | TouchedBeforeTheMachine | TheHostRunsAhead | TwoAtOnce => {}
    }
    let processes = if matches!(way, TwoAtOnce | UsedAndTwoAtOnce) {
        2
    } else {
        1
    };
    let busy = cpu_time();
    let took = thread::scope(|scope| {
        if way == TheHostRunsAhead {
            scope.spawn(|| touch(ram, len, &goes_on, &done));
        }
        let took = start(&machine, mib, processes);
        goes_on.store(false, Relaxed);
        took
    });
    let busy = cpu_time() - busy;
    machine.shutdown(Duration::ZERO).expect("it halts");
    (took, busy)
}
/// How a page may be cleared.
#[derive(Clone, Copy, Debug)]
enum Clears {
    /// A word for each turn of a loop: what the compiler's own `memset` does on arm64 without floating point, so in our kernel.
    AWordATurn,
    /// Eight words for each turn.
    EightWordsATurn,
    /// What the CPU has for it: `DC ZVA` on arm64, `rep stosb` on x86-64.
    AsTheCpuDoesIt,
}
/// Clears it page by page.
fn clear(start: usize, len: usize, how: Clears) {
    #[cfg(target_arch = "aarch64")]
    use std::arch::asm;
    for at in (start..start + len).step_by(4096) {
        // SAFETY: the caller's own memory, a whole page of it.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            match how {
                Clears::AWordATurn => {
                    asm!("2:", "str xzr, [{at}], #8", "cmp {at}, {end}", "b.cc 2b", at = inout(reg) at => _, end = in(reg) at + 4096)
                }
                Clears::EightWordsATurn => {
                    asm!("2:", "stp xzr, xzr, [{at}]", "stp xzr, xzr, [{at}, #16]", "stp xzr, xzr, [{at}, #32]",
                        "stp xzr, xzr, [{at}, #48]", "add {at}, {at}, #64", "cmp {at}, {end}", "b.cc 2b",
                        at = inout(reg) at => _, end = in(reg) at + 4096)
                }
                Clears::AsTheCpuDoesIt => {
                    let kind: usize;
                    asm!("mrs {}, dczid_el0", out(reg) kind);
                    assert_eq!(kind & 16, 0, "it may be used");
                    asm!("2:", "dc zva, {at}", "add {at}, {at}, {block}", "cmp {at}, {end}", "b.cc 2b", at = inout(reg) at => _,
                        end = in(reg) at + 4096, block = in(reg) 4usize << (kind & 15))
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        // SAFETY: the same.
        unsafe {
            use std::arch::asm;
            match how {
                Clears::AWordATurn => {
                    asm!("2:", "mov [{at}], {zero}", "add {at}, 8", "cmp {at}, {end}", "jb 2b", at = inout(reg) at => _,
                        end = in(reg) at + 4096, zero = in(reg) 0usize)
                }
                Clears::EightWordsATurn => {
                    asm!("2:", "mov [{at}], {zero}", "mov [{at} + 8], {zero}", "mov [{at} + 16], {zero}", "mov [{at} + 24], {zero}",
                        "mov [{at} + 32], {zero}", "mov [{at} + 40], {zero}", "mov [{at} + 48], {zero}", "mov [{at} + 56], {zero}",
                        "add {at}, 64", "cmp {at}, {end}", "jb 2b", at = inout(reg) at => _, end = in(reg) at + 4096,
                        zero = in(reg) 0usize)
                }
                Clears::AsTheCpuDoesIt => {
                    asm!("rep stosb", inout("rdi") at => _, inout("rcx") 4096usize => _, in("al") 0u8)
                }
            }
        }
    }
}
/// What this process pays for memory of its own, without any machine.
fn of_the_host(
    name: &str,
    mib: usize,
    turns: usize,
    before: impl Fn(usize, usize),
    what: impl Fn(usize, usize),
) {
    let len = mib << 20;
    let mut all = Vec::new();
    for _ in 0..turns {
        // SAFETY: a new mapping, and only this function has it.
        unsafe {
            let flags = libc::MAP_PRIVATE | libc::MAP_ANON;
            let at = libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                -1,
                0,
            );
            assert_ne!(at, libc::MAP_FAILED);
            before(at.expose_provenance(), len);
            let start = Instant::now();
            what(at.expose_provenance(), len);
            all.push(start.elapsed());
            libc::munmap(at, len);
        }
    }
    say(name, mib, all, None)
}
fn say(name: &str, mib: usize, mut took: Vec<Duration>, busy: Option<Vec<Duration>>) {
    took.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    let median = |all: &Vec<Duration>| ms(all[all.len() / 2]);
    let each = took[took.len() / 2].as_nanos() as usize / ((mib << 20) / page());
    print!(
        "{name:<28} median {:8.2} ms, from {:8.2} to {:8.2}, {each:6} ns for each page of the host",
        median(&took),
        ms(took[0]),
        ms(took[took.len() - 1])
    );
    match busy {
        Some(mut busy) => {
            busy.sort();
            println!(", CPU time {:8.2} ms", median(&busy))
        }
        None => println!(),
    }
}
fn main() {
    let args: Vec<usize> = env::args()
        .skip(1)
        .map(|a| a.parse().expect("a number"))
        .collect();
    let (turns, mib) = (
        args.first().copied().unwrap_or(10),
        args.get(1).copied().unwrap_or(512),
    );
    #[cfg(target_os = "linux")]
    if env::var_os("SMALL_PAGES").is_some() {
        // SAFETY: it changes nothing but this process's setting.
        let done = unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0) };
        assert_eq!(done, 0);
        println!("without huge pages")
    }
    println!(
        "{mib} MiB, {turns} turns, pages of the host: {} bytes",
        page()
    );
    let kernel =
        || carrick_bare::build_kernel_as("release", "carrick-kernel-linux", "carrick-kernel-linux");
    // SAFETY: nobody else is here yet.
    unsafe { env::remove_var("STUDY_CLEARS") };
    let today = kernel();
    // SAFETY: the same.
    unsafe { env::set_var("STUDY_CLEARS", "blocks") };
    let in_blocks = kernel();
    println!(
        "the two kernels are {}",
        if today == in_blocks {
            "the same"
        } else {
            "different"
        }
    );
    let [today, in_blocks] = [today, in_blocks].map(System::from_kernel_file);
    // As `against-docker` does it: both CPUs, and whatever else we have, on two cores with one cache.
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::cpus;
        let two = cpus::TwoCpus::of(&cpus::of_this_linux().expect("Linux says its CPUs"))
            .expect("two cores");
        two.tie().expect("it may run there")
    }
    let mut all = vec![(Vec::new(), Vec::new()); ALL.len()];
    for turn in 0..turns {
        for n in 0..ALL.len() {
            let n = (n + turn) % ALL.len();
            let kernel = if ALL[n] == UsedAndClearedInBlocks {
                &in_blocks
            } else {
                &today
            };
            let (took, busy) = once(kernel, ALL[n], mib);
            all[n].0.push(took);
            all[n].1.push(busy)
        }
    }
    for (way, (took, busy)) in ALL.iter().zip(all) {
        say(&format!("{way:?}"), mib, took, Some(busy))
    }
    let goes_on = AtomicBool::new(true);
    of_the_host(
        "host alone, one thread",
        mib,
        turns,
        |_, _| {},
        |at, len| touch(at, len, &goes_on, &AtomicUsize::new(0)),
    );
    of_the_host(
        "host alone, two threads",
        mib,
        turns,
        |_, _| {},
        |at, len| {
            thread::scope(|scope| {
                for half in 0..2 {
                    let goes_on = &goes_on;
                    scope.spawn(move || {
                        touch(
                            at + half * (len / 2),
                            len / 2,
                            goes_on,
                            &AtomicUsize::new(0),
                        )
                    });
                }
            })
        },
    );
    // One call for 2 MiB, instead of a fault for each page.
    of_the_host(
        "host alone, mlock by 2 MiB",
        mib,
        turns,
        |_, _| {},
        |at, len| {
            for at in (at..at + len).step_by(2 << 20) {
                let place = std::ptr::with_exposed_provenance(at);
                // SAFETY: it's the mapping that this was called with, and no byte changes.
                let done = unsafe { libc::mlock(place, 2 << 20) | libc::munlock(place, 2 << 20) };
                assert_eq!(done, 0, "{}", std::io::Error::last_os_error())
            }
        },
    );
    // Only clearing, of memory that is there: used memory costs that at the least.
    for how in [
        Clears::AWordATurn,
        Clears::EightWordsATurn,
        Clears::AsTheCpuDoesIt,
    ] {
        let used = |at, len| touch(at, len, &goes_on, &AtomicUsize::new(0));
        of_the_host(&format!("clears, {how:?}"), mib, turns, used, |at, len| {
            clear(at, len, how)
        })
    }
}
