//! Only for the study of #4821, never for `main`. `touch-study split|bare|host|both TURNS [more]`
#![allow(clippy::all, clippy::pedantic, clippy::restriction, clippy::disallowed_methods, missing_docs, unreachable_pub)]
#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn main() {}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn main() {
    study::main()
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod study {
    use carrick::{LaunchSpec, Machine, Running, Stdio, System};
    use carrick_hvf::study::{BEGAN, Bare, Before, Entries, QUALITY, bare, set_quality, superpage, ticks};
    use carrick_ladder::{programs, run::launch};
    use carrick_wire::Count;
    use std::{
        env,
        hint::black_box,
        sync::atomic::Ordering::*,
        thread,
        time::{Duration, Instant},
    };
    const REST: Duration = Duration::from_millis(50);
    const MARK: [u64; 2] = [0x7374_756b_2d34_3821, 0x5374_6f63_6b21_2126];
    const INTERACTIVE: u32 = 0x21;

    fn median(all: impl Iterator<Item = f64>) -> f64 {
        let mut all: Vec<f64> = all.collect();
        all.sort_by(f64::total_cmp);
        all[all.len() / 2]
    }
    fn usage() -> (f64, f64) {
        let used = unsafe {
            let mut used: libc::rusage = std::mem::zeroed();
            libc::getrusage(libc::RUSAGE_SELF, &mut used);
            used
        };
        let of = |t: libc::timeval| t.tv_sec as f64 * 1e3 + t.tv_usec as f64 / 1e3;
        (of(used.ru_utime) + of(used.ru_stime), (used.ru_minflt + used.ru_majflt) as f64)
    }
    unsafe extern "C" {
        fn proc_pid_rusage(pid: i32, flavor: i32, to: *mut u64) -> i32;
    }
    /// `rusage_info_v6`: all CPU time, that on fast cores, all cycles, those on fast cores, and the time that a thread stood in line.
    fn cores() -> [f64; 5] {
        let mut all = [0u64; 128];
        assert_eq!(unsafe { proc_pid_rusage(libc::getpid(), 6, all.as_mut_ptr()) }, 0);
        let at = |n: usize| all[n + 2] as f64;
        [at(0) + at(1), at(36) + at(37), at(30), at(39), at(34)]
    }
    /// The share of fast cores, their GHz, the GHz of the slow ones, and ms in line.
    fn between(a: [f64; 5], b: [f64; 5]) -> [f64; 4] {
        let [time, fast, cycles, fast_cycles, line] = std::array::from_fn(|n| b[n] - a[n]);
        let ns = 1e9 / 24e6;
        [fast / time, fast_cycles / (fast * ns), (cycles - fast_cycles) / ((time - fast) * ns), line * ns / 1e6]
    }
    #[derive(Clone, Copy, Debug)]
    struct Row {
        floor: u64,
        ceiling: u64,
        together: u64,
        mib: u32,
        before: Before,
        quality: u32,
        cpus: u32,
        /// Another program has had 512 MiB before.
        used: bool,
    }
    fn kernel_with(file: &[u8], row: &Row) -> System {
        let mark: Vec<u8> = MARK.iter().flat_map(|word| word.to_le_bytes()).collect();
        let places: Vec<usize> = file.windows(16).enumerate().filter(|(_, b)| *b == mark).map(|(at, _)| at).collect();
        assert_eq!(places.len(), 1);
        let part = if row.ceiling > 256 { 1 } else { 4 };
        let words = [row.floor * 256, row.ceiling * 256, row.together, part];
        let words: Vec<u8> = words.iter().flat_map(|n| n.to_le_bytes()).collect();
        let mut file = file.to_vec();
        file[places[0] + 16..places[0] + 48].copy_from_slice(&words);
        System::from_kernel_file(file)
    }
    #[derive(Clone, Copy, Default)]
    struct One {
        all: f64,
        launch: f64,
        user: f64,
        kernel: f64,
        end: f64,
        cpu: f64,
        host_faults: f64,
        faults: f64,
        stock: f64,
        steps: f64,
        step: f64,
        flushes: f64,
        wakes: f64,
        exits: f64,
        cores: [f64; 4],
    }
    fn run(machine: &Machine, args: &[&str]) {
        let spec = LaunchSpec { stdout: Stdio::Piped, ..launch(programs::named("forks"), args) };
        let output = machine.run(spec).and_then(Running::wait_with_output).expect("it runs");
        assert_eq!(output.end.code, 0, "{:?}", output.end);
    }
    fn once(kernel: &System, row: &Row, hz: f64) -> One {
        QUALITY.store(row.quality, SeqCst);
        let machine = Machine::builder(kernel.clone()).cpus(row.cpus).memory(1 << 30);
        let machine = machine.start(Duration::from_secs(60)).expect("a machine");
        if row.used {
            run(&machine, &["0", "512"])
        }
        row.before.does(REST);
        let stock = machine.stock_pages() as f64 / 256.0;
        let mib = row.mib.to_string();
        let args = ["0", &mib];
        let spec = launch(programs::named("forks"), if row.mib == 0 { &args[..1] } else { &args });
        let spec = LaunchSpec { stdout: Stdio::Piped, ..spec };
        let was = machine.study();
        let (counts, (cpu, faults)) = (machine.counts(), usage());
        let on = cores();
        let (t0, began) = (ticks(), Instant::now());
        let output = machine.run(spec).and_then(Running::wait_with_output).expect("it runs");
        let (all, t1) = (began.elapsed().as_secs_f64() * 1e3, ticks());
        let (cpu_after, faults_after) = usage();
        let cores = between(on, cores());
        let counts_after = machine.counts();
        let is = machine.study();
        assert_eq!(output.end.code, 0, "{:?}", output.end);
        let ended = machine.shutdown_counted(Duration::ZERO).expect("every CPU halts");
        let less = |n: usize| -> f64 { is.iter().zip(&was).map(|(is, was)| (is[n] - was[n]) as f64).sum::<f64>() / hz * 1e3 };
        let more = |what: Count| (counts_after[what as usize] - counts[what as usize]) as f64;
        // The guest's counter began when the host's said this.
        let began = BEGAN.load(SeqCst);
        // Without a program before it, the first way into a program is this one's.
        let first = is.iter().map(|cpu| cpu[0]).filter(|t| *t != 0).min().unwrap() + began;
        let last = is.iter().map(|cpu| cpu[2]).max().unwrap() + began;
        One {
            all,
            launch: if row.used { f64::NAN } else { (first - t0) as f64 / hz * 1e3 },
            user: less(4),
            kernel: less(1),
            end: (t1 - last) as f64 / hz * 1e3,
            cpu: cpu_after - cpu,
            host_faults: faults_after - faults,
            faults: more(Count::Fault),
            stock,
            steps: less(6) * hz / 1e3,
            step: less(5),
            flushes: more(Count::Flush),
            wakes: more(Count::Wake),
            exits: ended.exits as f64,
            cores,
        }
    }
    fn split(turns: usize, which: &str) {
        let file = carrick_bare::build_kernel_as("release", "carrick-kernel-linux", "carrick-kernel-linux");
        let hz: u64;
        unsafe { std::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz) };
        println!("counter {hz} Hz, mach ticks in 10 ms: {}", { let t = ticks(); thread::sleep(Duration::from_millis(10)); ticks() - t });
        let hz = hz as f64;
        use Before::*;
        let row = |stock, mib, before| Row { floor: stock, ceiling: if stock == 0 { 0 } else { stock.max(128) }, together: 64, mib, before, quality: 0, cpus: 2, used: false };
        let rows: Vec<Row> = match which {
            "small" => vec![
                row(32, 0, Nothing), row(32, 0, Sleep), row(32, 0, Spin),
                row(0, 64, Nothing), row(0, 64, Sleep), row(0, 64, Spin),
                row(32, 64, Nothing), row(32, 64, Sleep), row(32, 64, Spin),
                row(64, 64, Nothing), row(64, 64, Sleep), row(64, 64, Spin),
                Row { quality: INTERACTIVE, ..row(32, 64, Nothing) },
                Row { quality: INTERACTIVE, ..row(32, 64, Sleep) },
                Row { quality: INTERACTIVE, ..row(64, 64, Sleep) },
                Row { used: true, ..row(0, 64, Nothing) },
                Row { together: 512, ..row(64, 64, Spin) },
                Row { together: 512, ..row(32, 64, Nothing) },
                Row { cpus: 4, ..row(32, 64, Nothing) },
            ],
            "stock" => {
                let mut rows = Vec::new();
                for stock in [32, 64, 128, 192, 256] {
                    let of = |before| Row { ceiling: 256, ..row(stock, 512, before) };
                    rows.extend([of(Spin), of(Sleep), Row { together: 512, ..of(Spin) }])
                }
                rows.push(Row { cpus: 4, ..row(32, 512, Spin) });
                rows.push(Row { cpus: 4, ..row(128, 512, Spin) });
                rows
            }
            _ => vec![
                row(0, 512, Nothing), row(0, 512, Sleep), row(0, 512, Spin),
                row(32, 512, Nothing), row(32, 512, Sleep), row(32, 512, Spin),
                row(600, 512, Spin), row(600, 512, Sleep),
                Row { quality: INTERACTIVE, ..row(32, 512, Nothing) },
                Row { quality: INTERACTIVE, ..row(32, 512, Sleep) },
                Row { used: true, ..row(0, 512, Nothing) },
                Row { together: 512, ..row(32, 512, Nothing) },
                Row { together: 512, ..row(600, 512, Spin) },
                Row { cpus: 4, ..row(32, 512, Nothing) },
            ],
        };
        let kernels: Vec<System> = rows.iter().map(|row| kernel_with(&file, row)).collect();
        let mut took = vec![Vec::new(); rows.len()];
        // Each row runs a few times in a row, as in the measurement, and the first doesn't count.
        for _ in 0..turns {
            for (n, row) in rows.iter().enumerate() {
                for again in 0..5 {
                    let one = once(&kernels[n], row, hz);
                    if again > 0 { took[n].push(one) }
                }
            }
        }
        println!("| stock | MiB | before | qos | CPUs | at a time | used | all ms (least, most) | launch | in program | in kernel | end | CPU ms | host faults | guest faults | stock at start | steps | ms in steps | flushes | wakes | exits | on fast cores | their GHz | slow GHz | ms in line |");
        for (row, took) in rows.iter().zip(&took) {
            let m = |of: fn(&One) -> f64| median(took.iter().map(of));
            let least = took.iter().map(|one| one.all).fold(f64::MAX, f64::min);
            let most = took.iter().map(|one| one.all).fold(0.0, f64::max);
            println!(
                "| {} | {} | {:?} | {:#x} | {} | {} | {} | {:.3} ({least:.2}, {most:.2}) | {:.3} | {:.3} | {:.3} | {:.3} | {:.2} | {} | {} | {:.1} | {:.0} | {:.3} | {} | {} | {} | {:.2} | {:.2} | {:.2} | {:.2} |",
                row.floor, row.mib, row.before, row.quality, row.cpus, row.together, row.used,
                m(|o| o.all), m(|o| o.launch), m(|o| o.user), m(|o| o.kernel), m(|o| o.end), m(|o| o.cpu),
                m(|o| o.host_faults), m(|o| o.faults), m(|o| o.stock), m(|o| o.steps), m(|o| o.step),
                m(|o| o.flushes), m(|o| o.wakes), m(|o| o.exits),
                m(|o| o.cores[0]), m(|o| o.cores[1]), m(|o| o.cores[2]), m(|o| o.cores[3]),
            )
        }
    }
    fn bares(turns: usize) {
        println!("superpages: {}", superpage());
        use Before::*;
        let row = |mib, cpus, before| Bare { mib, cpus, host_first: false, entries: Entries::Of4K, before, woven: false };
        let mut rows = Vec::new();
        for mib in [64, 512] {
            for cpus in [1, 2, 4] {
                for before in [Nothing, Sleep, Spin] { rows.push((row(mib, cpus, before), 0)) }
            }
            rows.push((Bare { host_first: true, ..row(mib, 1, Spin) }, 0));
            rows.push((Bare { host_first: true, ..row(mib, 2, Spin) }, 0));
            rows.push((Bare { entries: Entries::Of2M, ..row(mib, 1, Spin) }, 0));
            rows.push((Bare { woven: true, ..row(mib, 2, Spin) }, 0));
            rows.push((row(mib, 1, Sleep), INTERACTIVE));
            rows.push((row(mib, 2, Sleep), INTERACTIVE));
        }
        let mut took = vec![Vec::new(); rows.len()];
        for turn in 0..turns + 1 {
            for (n, (row, class)) in rows.iter().enumerate() {
                QUALITY.store(*class, SeqCst);
                for _ in 0..2 {
                    let one = bare(*row);
                    if turn > 0 { took[n].push(one) }
                }
            }
        }
        println!("| MiB | CPUs | before | host first | entries | woven | qos | first ms (least, most) | ns each 16 KiB | again ns | a write to each 4 KiB, ns each 16 KiB | clear ns each 16 KiB | exits |");
        for ((row, class), took) in rows.iter().zip(&took) {
            let each = (row.mib * 64) as f64;
            let m = |of: fn(&carrick_hvf::study::Took) -> f64| median(took.iter().map(of));
            let first = m(|o| o.first);
            let least = took.iter().map(|one| one.first).fold(f64::MAX, f64::min) / 1e6;
            let most = took.iter().map(|one| one.first).fold(0.0, f64::max) / 1e6;
            println!(
                "| {} | {} | {:?} | {} | {:?} | {} | {class:#x} | {:.3} ({least:.2}, {most:.2}) | {:.0} | {:.1} | {:.1} | {:.1} | {} |",
                row.mib, row.cpus, row.before, row.host_first, row.entries, row.woven, first / 1e6, first / each,
                m(|o| o.again) / each, m(|o| o.pages) / each, m(|o| o.clears) / each, m(|o| o.exits as f64)
            )
        }
    }
    /// So many starts in a row, as in the measurement, and how each went.
    fn series(many: usize, mib: u32, stock: u64) {
        let file = carrick_bare::build_kernel_as("release", "carrick-kernel-linux", "carrick-kernel-linux");
        for before in [Before::Nothing, Before::Sleep] {
            let row = Row { floor: stock, ceiling: 128, together: 64, mib, before, quality: 0, cpus: 2, used: false };
            let kernel = kernel_with(&file, &row);
            for turn in 0..2 {
                // As after Docker's turn: nothing of ours has run for a while.
                thread::sleep(Duration::from_millis(500));
                let all: Vec<One> = (0..many).map(|_| once(&kernel, &row, 24e6)).collect();
                let sum: f64 = all.iter().map(|one| one.all).sum();
                println!("series {many} of {mib} MiB, stock {stock}, before {before:?}, turn {turn}: {sum:.1} ms in all");
                for some in all.chunks(many.div_ceil(10)) {
                    let m = |of: fn(&One) -> f64| median(some.iter().map(of));
                    println!("  {:.2} ms, in program {:.2}, in kernel {:.2}, steps {:.0} taking {:.2} ms, host faults {}, on fast cores {:.2} at {:.2} GHz, slow ones {:.2} GHz, in line {:.2} ms",
                        m(|o| o.all), m(|o| o.user), m(|o| o.kernel), m(|o| o.steps), m(|o| o.step), m(|o| o.host_faults),
                        m(|o| o.cores[0]), m(|o| o.cores[1]), m(|o| o.cores[2]), m(|o| o.cores[3]))
                }
            }
        }
    }
    /// The same work of a plain program again and again, in short pieces.
    fn host(turns: usize) {
        const PIECES: usize = 200;
        fn work(rounds: u64) -> u64 {
            let mut x = black_box(1u64);
            for n in 0..rounds { x = black_box(x.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ n) }
            x
        }
        let mut memory = vec![1u8; 64 << 20];
        let page = memory.len() / PIECES;
        // About 50 us each on a fast CPU that is awake.
        let begins = Instant::now();
        while begins.elapsed() < Duration::from_millis(100) { work(1000); }
        let t = Instant::now();
        work(1_000_000);
        let rounds = (50_000.0 / (t.elapsed().as_nanos() as f64 / 1e6)) as u64;
        println!("{rounds} rounds each piece");
        for class in [0, INTERACTIVE] {
            for before in [Before::Nothing, Before::Spin, Before::Sleep] {
                for kind in ["counting", "clearing 64 MiB", "first touch of 64 MiB"] {
                    let mut all = Vec::new();
                    for _ in 0..turns * 2 {
                        let memory = &mut memory;
                        all.push(thread::scope(|scope| scope.spawn(move || {
                            set_quality(class);
                            // Awake first, whatever comes then.
                            Before::Spin.does(Duration::from_millis(20));
                            before.does(REST);
                            let fresh = (kind.starts_with("first")).then(|| unsafe {
                                libc::mmap(std::ptr::null_mut(), 64 << 20, 3, libc::MAP_PRIVATE | libc::MAP_ANON, -1, 0).cast::<u8>()
                            });
                            let on = cores();
                            let mut at = Vec::with_capacity(PIECES + 1);
                            at.push(Instant::now());
                            for n in 0..PIECES {
                                match (kind, fresh) {
                                    ("counting", _) => { black_box(work(rounds)); }
                                    (_, None) => { memory[n * page..(n + 1) * page].fill(0); black_box(&memory); }
                                    (_, Some(fresh)) => for at in (n * page..(n + 1) * page).step_by(16384) {
                                        unsafe { fresh.add(at).write_volatile(1) }
                                    }
                                }
                                at.push(Instant::now())
                            }
                            let on = between(on, cores());
                            if let Some(fresh) = fresh { unsafe { libc::munmap(fresh.cast(), 64 << 20); } }
                            (at.windows(2).map(|two| (two[1] - two[0]).as_secs_f64() * 1e6).collect::<Vec<f64>>(), on)
                        }).join().unwrap()));
                    }
                    let on: [f64; 4] = std::array::from_fn(|n| median(all.iter().map(|one: &(Vec<f64>, [f64; 4])| one.1[n])));
                    let all: Vec<Vec<f64>> = all.into_iter().map(|one| one.0).collect();
                    let whole = median(all.iter().map(|one| one.iter().sum::<f64>() / 1e3));
                    let piece = |from: usize, to: usize| median(all.iter().map(|one| one[from..to].iter().sum::<f64>() / (to - from) as f64));
                    println!("qos {class:#x}, before {before:?}, {kind}: all {whole:.3} ms; us a piece at 0-4: {:.1}, 5-19: {:.1}, 20-49: {:.1}, 50-99: {:.1}, 100-199: {:.1}; on fast cores {:.2}, GHz {:.2}, slow GHz {:.2}",
                        piece(0, 5), piece(5, 20), piece(20, 50), piece(50, 100), piece(100, 200), on[0], on[1], on[2]);
                }
            }
        }
    }
    pub fn main() {
        let args: Vec<String> = env::args().skip(1).collect();
        let turns = args.get(1).map_or(5, |n| n.parse().unwrap());
        match args[0].as_str() {
            "split" => split(turns, args.get(2).map_or("small", String::as_str)),
            "bare" => bares(turns),
            "host" => host(turns),
            "series" => series(turns, args[2].parse().unwrap(), args[3].parse().unwrap()),
            other => panic!("{other}"),
        }
    }
}
