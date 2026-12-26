//! Only for tracing, and never landed: one timed program on carrick alone, and who holds the kernel's one lock meanwhile.
//!
//! cargo run --release -p carrick-ladder --bin trace-one -- touches-4-processes-apart 20 4
//!
//! It is the program, so many rounds, and so many CPUs. A page is one new page of the program. The times are ticks of the CPU's counter:
//! the TSC on x86-64, and `CNTVCT_EL0` on arm64.
use carrick::{Machine, Running, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{
    programs::{MEASURED, Rounds, TIMED},
    run::launch_timed,
    times::MEMORY,
};
use carrick_sync::trace::{MAGIC, PLACES, STACKS, Table};
use std::time::{Duration, Instant};

fn main() {
    let words: Vec<_> = std::env::args().skip(1).collect();
    let [name, rounds, cpus] = &words[..] else {
        panic!("NAME ROUNDS CPUS")
    };
    let mut timed = *TIMED
        .iter()
        .chain(MEASURED)
        .find(|one| one.name == name)
        .expect("a timed program");
    timed.rounds = Some(Rounds(rounds.parse().unwrap()));
    let kernel = System::from_kernel_file(build_kernel_as(
        "release",
        "carrick-kernel-linux",
        "carrick-kernel-linux",
    ));
    let machine = Machine::builder(kernel)
        .cpus(cpus.parse().unwrap())
        .memory(MEMORY)
        .start(Duration::from_secs(100))
        .unwrap();
    println!("pid {}", std::process::id());
    let start = Instant::now();
    let output = machine
        .run(launch_timed(&timed).unwrap())
        .and_then(Running::wait_with_output)
        .unwrap();
    println!(
        "{name}={rounds} on {cpus} CPUs: {:?} after {:?}",
        output.end,
        start.elapsed()
    );
    let words =
        |at: usize, count: usize| unsafe { std::slice::from_raw_parts(at as *const u64, count) };
    let load =
        |word: &std::sync::atomic::AtomicUsize| word.load(std::sync::atomic::Ordering::Relaxed);
    let (from, len) = (
        load(&carrick_machine::LAST_RAM.0),
        load(&carrick_machine::LAST_RAM.1),
    );
    let to = from + len;
    'found: {
        for at in (from..to).step_by(4096) {
            if words(at, 3) != MAGIC {
                continue;
            }
            let table = words(at, size_of::<Table>() / 8);
            let mut all = std::collections::BTreeMap::<String, [u64; 4]>::new();
            for place in 0..PLACES {
                let name = &table[4 + place * 160..][..160];
                if name[0] == 0 {
                    continue;
                }
                let text: Vec<u8> = name[2..]
                    .iter()
                    .flat_map(|w| w.to_le_bytes())
                    .take(name[1] as usize)
                    .collect();
                let mut text = String::from_utf8_lossy(&text).into_owned();
                for (long, short) in [
                    (
                        "carrick_kernel::sched::Real<carrick_cpu_x86::cpu::X86>",
                        "S",
                    ),
                    (
                        "carrick_kernel::sched::Real<carrick_cpu_arm64::cpu::Arm64>",
                        "S",
                    ),
                    ("carrick_sync::level::", ""),
                    ("carrick_sync::", ""),
                    ("{{closure}}", "{}"),
                    ("carrick_mem::", ""),
                    ("carrick_guest_linux::", "linux::"),
                    ("carrick_kernel::", "kernel::"),
                    ("core::result::", ""),
                    ("core::option::", ""),
                ] {
                    text = text.replace(long, short)
                }
                let sum = all.entry(text).or_default();
                for stack in 0..STACKS {
                    for what in 0..4 {
                        sum[what] += table[4 + PLACES * 160 + (stack * PLACES + place) * 4 + what]
                    }
                }
            }
            let mut all: Vec<_> = all.into_iter().collect();
            all.sort_by_key(|(_, n)| std::cmp::Reverse(n[2]));
            let pages = 65536.0 * rounds.parse::<f64>().unwrap();
            let total = all.iter().fold([0; 4], |mut t, (_, n)| {
                (0..4).for_each(|i| t[i] += n[i]);
                t
            });
            #[cfg(target_arch = "aarch64")]
            let hz: u64 = unsafe {
                let hz;
                std::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz);
                hz
            };
            #[cfg(target_arch = "x86_64")]
            let hz = {
                let (then, start) = (carrick_sync::trace::now(), Instant::now());
                std::thread::sleep(Duration::from_millis(100));
                ((carrick_sync::trace::now() - then) as f64 / start.elapsed().as_secs_f64()) as u64
            };
            println!("{hz} ticks a second");
            println!("holds/page  waited/page  held/page  held each  waited>200   place (ticks)");
            for (name, n) in all
                .iter()
                .take(9)
                .chain([&("all of them".to_owned(), total)])
            {
                println!(
                    "{:10.3} {:12.1} {:10.1} {:10.1} {:10.1}%   {name}",
                    n[0] as f64 / pages,
                    n[1] as f64 / pages,
                    n[2] as f64 / pages,
                    n[2] as f64 / n[0] as f64,
                    100.0 * n[3] as f64 / n[0] as f64
                )
            }
            break 'found;
        }
    }
    machine.shutdown(Duration::ZERO).unwrap();
}
