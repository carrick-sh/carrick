//! `carrick-mem` on this machine's real CPUs: `kernel/memory.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick_bare::{End, TestKernel, passes as passes_on, run as run_on};
#[cfg(target_os = "macos")]
use carrick_hvf::Hvf as Machine;
#[cfg(target_os = "linux")]
use carrick_kvm::{Kvm as Machine, KvmOptions};
use carrick_ladder::kernels::MEMORY;
use carrick_machine::{Backend, HaltCode};
use std::{
    fs,
    process::Command,
    sync::{LazyLock, Mutex, PoisonError},
};

/// It is built here, as the ladder's own kernel files are: as fast as the product, and with every
/// check on.
static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| {
    let target = if cfg!(target_arch = "x86_64") {
        "x86_64-unknown-none"
    } else {
        "aarch64-unknown-none-softfloat"
    };
    let out = Command::new(env!("CARGO"))
        .args([
            "build",
            "--locked",
            "--profile=checked",
            "--message-format=json",
        ])
        .args(["-p=carrick-ladder", "--bin=memory", "--target", target])
        // Read now, not at build time: a shared target directory may hold another checkout's test.
        .current_dir(std::env::var("CARGO_MANIFEST_DIR").expect("run it with `cargo test`"))
        .output()
        .expect("run cargo");
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{why}");
    let text = String::from_utf8(out.stdout).expect("JSON is text");
    let file = text.lines().find_map(|line| {
        let said: serde_json::Value = serde_json::from_str(line).expect("each line is JSON");
        Some(said["executable"].as_str()?.to_owned())
    });
    TestKernel {
        file: fs::read(file.expect("cargo says where it is")).expect("read it"),
        tests: MEMORY,
    }
});

#[cfg(target_os = "linux")]
const OPTIONS: <Machine as Backend>::Options = KvmOptions {
    kick_signal: libc::SIGUSR1,
};
#[cfg(target_os = "macos")]
const OPTIONS: <Machine as Backend>::Options = ();

/// One machine at a time: a Mac has one for each process, and each test wants its CPUs to itself.
fn alone<R>(f: impl FnOnce() -> R) -> R {
    static ONE: Mutex<()> = Mutex::new(());
    let _guard = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    f()
}
fn passes(test: &str, rounds: u32) -> End {
    let end = alone(|| passes_on::<Machine>(&KERNEL, OPTIONS, test, 2, rounds));
    println!("{test}: {end}");
    end
}

#[test]
fn freed_frames_are_never_read() {
    passes("freed_frames_are_never_read", 20_000);
}
/// The allocator itself stops the machine, and says why.
fn stops(test: &str, why: &str) {
    let end = alone(|| run_on::<Machine>(&KERNEL, OPTIONS, test, 1, 1));
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    let [crash] = &end.crashes[..] else {
        panic!("one CPU stops: {end}")
    };
    assert!(crash.why.contains(why), "{end}");
}
const WRITTEN: &str = "wrote to memory after it was given back";
#[test]
fn control_written_after_it_was_freed() {
    stops("control_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_link_written_after_it_was_freed() {
    stops("control_link_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_piece_written_after_it_was_freed() {
    stops("control_piece_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_frame_given_back_twice() {
    stops(
        "control_frame_given_back_twice",
        "came back that wasn't out",
    );
}
#[test]
fn a_frame_that_claims_to_be_free() {
    passes("a_frame_that_claims_to_be_free", 200);
}
#[test]
fn stacks_are_reused() {
    passes("stacks_are_reused", 5_000);
}
#[test]
fn neighbouring_frames_or_no_memory() {
    let end = passes("neighbouring_frames_or_no_memory", 1_000);
    let [_, _, refused, long, single, ..] = end.out;
    println!("{refused} refused; then {long} of 2 MiB, or {single} single frames");
}
#[test]
fn the_last_ref_ends_at_a_drain_point() {
    passes("the_last_ref_ends_at_a_drain_point", 5_000);
}
#[test]
fn collections_keep_what_they_hold() {
    passes("collections_keep_what_they_hold", 20);
}
#[test]
fn an_empty_space_gives_back_its_root() {
    passes("an_empty_space_gives_back_its_root", 20_000);
}
#[test]
fn a_right_goes_everywhere() {
    let end = passes("a_right_goes_everywhere", 20_000);
    // EXPERIMENT (#4498): the kernel goes on, and says all it found out.
    let found = [&end.out[3..6], &end.out[14..]].concat();
    assert_eq!(found, [0; 7], "STILL THERE: {}", words(&end.out));
}
#[test]
fn a_change_costs_one_flush() {
    passes("a_change_costs_one_flush", 100);
}
#[test]
fn a_right_that_is_added_works_at_once() {
    passes("a_right_that_is_added_works_at_once", 20_000);
}
#[test]
fn a_space_gives_back_every_frame() {
    passes("a_space_gives_back_every_frame", 300);
}
#[test]
fn a_transfer_stops_at_a_hole() {
    passes("a_transfer_stops_at_a_hole", 5_000);
}
#[test]
fn a_copy_carries_on_where_it_stopped() {
    passes("a_copy_carries_on_where_it_stopped", 1_000);
}
#[test]
fn control_copy_into_another_space() {
    stops(
        "control_copy_into_another_space",
        "slice 2: another program's memory",
    );
}
#[test]
fn what_a_space_refuses() {
    passes("what_a_space_refuses", 100);
}
#[test]
fn code_runs_whichever_way_it_comes() {
    passes("code_runs_whichever_way_it_comes", 5_000);
}
#[test]
fn code_runs_once_it_may() {
    passes("code_runs_once_it_may", 5_000);
}

/// EXPERIMENT (#4498), not for landing. The same rounds in four ways, in turns, on one host.
/// `ONLY` picks one of them by its number.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "an experiment"]
fn how_often_a_right_stays() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicI32, Ordering::Relaxed},
        },
        thread,
        time::{Duration, Instant},
    };
    const WAYS: [&str; 4] = [
        "a parked CPU is left to KVM",
        "the same, and no thread moves to another core",
        "every CPU is interrupted, and KVM isn't asked",
        "KVM is asked, and every CPU is interrupted as well",
    ];
    let number =
        |name: &str| -> Option<u64> { std::env::var(name).ok().and_then(|n| n.parse().ok()) };
    let seconds = number("SECONDS_LONG").unwrap_or(60);
    let at_once = number("AT_ONCE").unwrap_or(4);
    let only = number("ONLY").map(|n| n as usize);
    let cores = thread::available_parallelism().expect("a number").get();
    let model = fs::read_to_string("/proc/cpuinfo").expect("a file");
    let model = model.lines().find(|l| l.starts_with("model name"));
    let model = model.expect("a name").to_owned();
    println!("{model}, {cores} cores");
    LazyLock::force(&KERNEL);
    println!("{}", moved_about());
    // On GitHub each runner does all of it, one after the other.
    if std::env::var_os("CI").is_some() {
        for (what, how) in [
            ("the rounds alone", "SECONDS_LONG=270"),
            ("this whole test program", "SECONDS_LONG=270 WHOLE=2"),
            ("while the host moves the memory", "SECONDS_LONG=180 MOVE=1"),
            ("a whole CI run", "SECONDS_LONG=1 WHOLE=1"),
        ] {
            println!("==== {what}");
            let mut one = Command::new(std::env::current_exe().expect("a file"));
            one.args([
                "how_often_a_right_stays",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env_remove("CI");
            one.envs(how.split(' ').filter_map(|set| set.split_once('=')));
            println!("==== {what}: {}", one.status().expect("run it"));
        }
        return;
    }
    if number("WHOLE") == Some(1) {
        return again_and_again(seconds, whole_run);
    }
    if number("WHOLE") == Some(2) {
        let me = || Command::new(std::env::current_exe().expect("a file"));
        return again_and_again(seconds, me);
    }
    let moves = number("MOVE") == Some(1);
    carrick_machine::SMALL_PAGES.store(moves, Relaxed);
    let rounds = if moves { 2_000 } else { 20_000 };
    if moves {
        thread::spawn(|| {
            const BLOCK: usize = 2 << 20;
            let (mut done, mut n) = ([0u64; 2], 0);
            loop {
                n += 1;
                // Nobody gives any RAM back while we hold this.
                let all = carrick_machine::ALL_RAM.lock().expect("no panic");
                for (at, len) in all.iter() {
                    let at = at + n * BLOCK % len;
                    // SAFETY: it's mapped, and no byte of it changes. The second splits a large page, and
                    // the third copies the small ones into a new large one.
                    let moved = unsafe {
                        libc::madvise(at as *mut _, BLOCK, libc::MADV_HUGEPAGE);
                        libc::madvise(at as *mut _, 4096, libc::MADV_COLD);
                        libc::madvise(at as *mut _, BLOCK, libc::MADV_COLLAPSE)
                    };
                    done[usize::from(moved != 0)] += 1;
                }
                drop(all);
                if n % 20_000 == 0 {
                    println!(
                        "{} blocks are large pages, {} refused; {}",
                        done[0],
                        done[1],
                        moved_about()
                    );
                }
                thread::sleep(Duration::from_micros(50));
            }
        });
    }
    let began = Instant::now();
    let mut all = [[0u64; 20]; 4];
    let mut machine = 0;
    while began.elapsed() < Duration::from_secs(seconds) {
        for way in (0..4).filter(|way| only.is_none_or(|only| only == *way)) {
            carrick_kvm::NO_PARKED.store(way == 2, Relaxed);
            carrick_kvm::BOTH.store(way == 3, Relaxed);
            machine += at_once;
            let (machine, model) = (machine, &model);
            let ends: Vec<End> = thread::scope(|s| {
                let start = |n: u64| {
                    let threads = Arc::new([0, 0].map(AtomicI32::new));
                    let model = model.clone();
                    let prepare = move |id: carrick_machine::CpuId| {
                        let me = id.0 as usize;
                        if way == 1 {
                            let core = (n as usize * 2 + me) % cores;
                            // SAFETY: a plain set of bits, for this thread.
                            unsafe {
                                let mut set: libc::cpu_set_t = std::mem::zeroed();
                                libc::CPU_SET(core, &mut set);
                                libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set);
                            }
                        }
                        // SAFETY: asks for a number.
                        threads[me].store(unsafe { libc::gettid() }, Relaxed);
                        let (threads, model) = (threads.clone(), model.clone());
                        carrick_bare::ON_RING.set(Some(Box::new(move || {
                            let on = threads.each_ref().map(|t| {
                                let stat = format!("/proc/self/task/{}/stat", t.load(Relaxed));
                                let stat = fs::read_to_string(stat).expect("it runs");
                                // `proc_pid_stat(5)`: (39) processor. The name may hold spaces.
                                let after = stat.rsplit(')').next().expect("a name");
                                after.split_whitespace().nth(36).expect("a number").to_owned()
                            });
                            let at = began.elapsed().as_millis();
                            println!(
                                "STILL THERE at {at} ms, machine {}, {}: CPU 1 found it on core {}, and CPU 0 is on core {}; {model}",
                                machine + n, WAYS[way], on[1], on[0]
                            )
                        })));
                    };
                    s.spawn(move || {
                        let test = "a_right_goes_everywhere";
                        carrick_bare::run_with::<Machine>(
                            &KERNEL, OPTIONS, test, 2, rounds, prepare,
                        )
                    })
                };
                let all: Vec<_> = (0..at_once).map(start).collect();
                all.into_iter().map(|t| t.join().expect("it ran")).collect()
            });
            for (n, end) in ends.iter().enumerate() {
                let mine = &mut all[way];
                mine[18] += 1;
                if end.halt != HaltCode::DONE {
                    mine[19] += 1;
                    println!("FAILED, {}: {end}", WAYS[way]);
                }
                for (word, (sum, new)) in mine.iter_mut().zip(end.out).enumerate() {
                    *sum = if matches!(word, 6 | 10..=13) {
                        new.max(*sum)
                    } else {
                        *sum + new
                    };
                }
                if [&end.out[3..6], &end.out[14..]].concat() != [0; 7] {
                    println!(
                        "machine {}, {}: {}",
                        machine + n as u64,
                        WAYS[way],
                        words(&end.out)
                    );
                }
            }
        }
    }
    for (way, sums) in WAYS.iter().zip(all) {
        println!(
            "RESULT {way}: {} machines, {} failed; {}",
            sums[18],
            sums[19],
            words(&sums)
        );
    }
}
/// How often the host has moved memory about since it started.
#[cfg(target_os = "linux")]
fn moved_about() -> String {
    let all = fs::read_to_string("/proc/vmstat").expect("a file");
    let what = [
        "compact_success ",
        "pgmigrate_success ",
        "thp_collapse_alloc ",
        "thp_fault_fallback ",
        "thp_split_page ",
    ];
    let of_these = |line: &&str| what.iter().any(|what| line.starts_with(what));
    all.lines().filter(of_these).collect::<Vec<_>>().join(", ")
}
/// Runs `tests` over and over, and says what failed in them.
#[cfg(target_os = "linux")]
fn again_and_again(seconds: u64, mut tests: impl FnMut() -> Command) {
    let began = std::time::Instant::now();
    let (mut runs, mut bad) = (0, 0);
    while began.elapsed().as_secs() < seconds {
        let before = moved_about();
        let ran = tests().output().expect("run it");
        runs += 1;
        let said = String::from_utf8_lossy(&ran.stdout);
        let worth = |line: &&str| {
            let words = ["... FAILED", "panicked at", "STILL THERE", "halt 1"];
            words.iter().any(|w| line.contains(w))
        };
        for line in said.lines().filter(worth) {
            println!("RUN {runs}: {line}")
        }
        if !ran.status.success() {
            bad += 1;
            let end = began.elapsed().as_secs();
            println!(
                "RUN {runs}: {} after {end} s; {before}; then {}",
                ran.status,
                moved_about()
            );
        }
    }
    println!("RESULT {runs} runs, {bad} failed; {}", moved_about());
}
/// All tests of the workspace, built from nothing, as CI does it.
#[cfg(target_os = "linux")]
fn whole_run() -> Command {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = root.join("target/again");
    let cargo = |args: &str| {
        let mut cargo = Command::new(env!("CARGO"));
        cargo
            .args(args.split(' '))
            .current_dir(&root)
            .env("CARGO_TARGET_DIR", &target);
        cargo
    };
    let _ = fs::remove_dir_all(&target);
    let bare = "build --locked --release --target x86_64-unknown-none -p carrick-bare";
    assert!(cargo(bare).status().expect("run cargo").success());
    cargo("test --locked --workspace --all-targets --no-fail-fast")
}
#[cfg(target_os = "linux")]
fn words(o: &[u64]) -> String {
    format!(
        "flushes: {} answered, {} parked at once, {} parked while we waited; the right stayed after {}, {}, {} of them; on the second try in {}; after leaving the guest in {}; at most {} ticks before leaving, {} in all (it stops looking at 1,000,000,000); after a fresh table in {}; the entry at {:#x} is {:#x} to CPU 1 and {:#x} to CPU 0; a second look came too early {} times without a fence, {} with one; and after a slow walk {} times without, {} with one",
        o[0],
        o[1],
        o[2],
        o[3],
        o[4],
        o[5],
        o[8],
        o[9],
        o[10],
        o[6],
        o[7],
        o[13],
        o[11],
        o[12],
        o[14],
        o[15],
        o[16],
        o[17]
    )
}
