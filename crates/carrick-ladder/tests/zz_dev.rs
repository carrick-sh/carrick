//! Scratch, not for a commit on main. By hand: `DEV_CASE=pairs DEV_CPUS=4 DEV_RUNS=20 cargo test -p carrick-ladder --test zz_dev -- --exact dev --nocapture` runs one
//! case. `survey` runs all of slice `DEV_SLICE` (4) and says which agree with their records. `compiles` (ignored) writes the bytes of `DEV_CASE` for both CPUs.
//! Not for the repository: runs one case on carrick, and says what it said. DEV_CASE, DEV_CPUS, DEV_RUNS.
use carrick::{Machine, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    early::{Early, SLICES},
    packed::ForCarrick,
    programs::TargetArch,
};
use carrick_wire::Count;
use std::{collections::BTreeMap, time::Duration};
fn var(name: &str, or: &str) -> String {
    std::env::var(name).unwrap_or(or.into())
}
#[test]
fn dev() {
    let (want, cpus) = (
        var("DEV_CASE", "two_threads"),
        var("DEV_CPUS", "2").parse().unwrap(),
    );
    let runs: u32 = var("DEV_RUNS", "1").parse().unwrap();
    let arch = TargetArch::host().unwrap();
    let (early, case) = SLICES
        .iter()
        .find_map(|early| Some((early, early.run(arch).find(|case| case.name == want)?)))
        .expect("such a case");
    let programs: Vec<_> = early
        .programs
        .iter()
        .copied()
        .filter(|spec| spec.name == case.program)
        .collect();
    let early = Early {
        slice: early.slice,
        image: early.image,
        programs: programs.leak(),
        cases: vec![*case].leak(),
        not_ready: &[],
        later: &[],
    };
    let image = ForCarrick::new(&early, arch).expect("its image");
    let kernel = build_kernel("carrick-ladder", "kernel-test");
    let machine = Machine::builder(System::from_kernel_file(kernel))
        .cpus(cpus)
        .memory(256 << 20);
    let machine = machine.start(Duration::from_secs(20)).expect("a machine");
    let began = std::time::Instant::now();
    let mut all = BTreeMap::<String, u32>::new();
    for n in 0..runs {
        let running = machine.run(image.launch(case)).expect("it starts");
        let (tell, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || tell.send(running.wait_with_output()));
        let Ok(out) = ended.recv_timeout(Duration::from_secs(20)) else {
            panic!("run {n} hasn't ended\n{}", machine.give_up());
        };
        let out = out.unwrap();
        let said = format!(
            "{:?}\n{}{}",
            out.end,
            String::from_utf8_lossy(&out.stdout.bytes),
            String::from_utf8_lossy(&out.stderr.bytes)
        );
        *all.entry(said).or_default() += 1;
    }
    let took = began.elapsed();
    for (said, times) in &all {
        println!("== {times} times\n{said}")
    }
    let counts = machine
        .shutdown_counted(Duration::ZERO)
        .expect("every CPU halts");
    let count = |what: Count| counts.kernel[what as usize];
    println!(
        "unknown calls {}, frames {}, pieces {}, stacks {}, {:?} for each run",
        count(Count::UnknownCall),
        count(Count::FrameOut) - count(Count::FrameBack),
        count(Count::PieceOut) - count(Count::PieceBack),
        count(Count::StackOut) - count(Count::StackBack),
        took / runs
    );
}
/// Writes the compiled program of DEV_CASE for both CPUs.
#[test]
#[ignore]
fn compiles() {
    use carrick_ladder::{facts, programs};
    let want = var("DEV_CASE", "two_threads");
    let its = facts::programs()
        .find(|one| one.spec.name == want)
        .expect("such a program");
    let dir = std::env::temp_dir().join(format!("compiles-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for arch in TargetArch::ALL {
        let bytes = programs::build(&its.spec, arch, &dir).expect("it compiles");
        std::fs::write(programs::committed_path(&its.spec, arch), bytes).unwrap();
    }
}
/// Every case of slice DEV_SLICE beside its record: DEV_CPUS, DEV_ONLY (a prefix).
#[test]
fn survey() {
    use carrick_ladder::{
        early::Image,
        native::{Linux, RunDigest, compare_run, early_record_of},
        run::status,
    };
    use std::sync::Mutex;
    let slice: u8 = var("DEV_SLICE", "4").parse().unwrap();
    let only = var("DEV_ONLY", "");
    let cpus = var("DEV_CPUS", "2").parse().unwrap();
    let shows = var("DEV_SHOWS", "0") == "1";
    let arch = TargetArch::host().unwrap();
    let early = SLICES
        .iter()
        .find(|one| one.slice == slice && one.image == Image::Small)
        .unwrap();
    let image = ForCarrick::new(early, arch).expect("its image");
    let now = Linux::taken(arch, early.image).expect("the runner's files");
    let kernel = build_kernel("carrick-ladder", "kernel-test");
    let all: Vec<_> = early
        .cases(arch)
        .filter(|case| case.name.starts_with(&only))
        .collect();
    let (left, says) = (Mutex::new(all), Mutex::new(Vec::new()));
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while let Some(case) = {
                    let one = left.lock().unwrap().pop();
                    one
                } {
                    let one = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let Ok(linux) = early_record_of(case, arch, &now) else {
                            return "no record".into();
                        };
                        let machine = Machine::builder(System::from_kernel_file(kernel.clone()))
                            .cpus(cpus)
                            .memory(256 << 20);
                        let machine = machine.start(Duration::from_secs(20)).expect("a machine");
                        let running = match machine.run(image.launch(case)) {
                            Ok(it) => it,
                            Err(why) => return format!("STARTS NOT {why:?}"),
                        };
                        let (tell, ended) = std::sync::mpsc::channel();
                        std::thread::spawn(move || tell.send(running.wait_with_output()));
                        let Ok(out) = ended.recv_timeout(Duration::from_secs(20)) else {
                            let why = format!("{}", machine.give_up());
                            return format!(
                                "HANGS {}",
                                if shows {
                                    why
                                } else {
                                    why.chars().take(300).collect()
                                }
                            );
                        };
                        let Ok(out) = out else {
                            return "FAILS in the machine".into();
                        };
                        let here =
                            RunDigest::of(status(out.end), &out.stdout.bytes, &out.stderr.bytes);
                        let same = compare_run(&linux, &linux.kernel, &here);
                        let counts = machine.shutdown_counted(Duration::ZERO).expect("halts");
                        let count = |what: Count| counts.kernel[what as usize];
                        let left = [
                            count(Count::FrameOut) - count(Count::FrameBack),
                            count(Count::PieceOut) - count(Count::PieceBack),
                            count(Count::StackOut) - count(Count::StackBack),
                        ];
                        let said = if shows {
                            format!(
                                "\n{}{}",
                                String::from_utf8_lossy(&out.stdout.bytes),
                                String::from_utf8_lossy(&out.stderr.bytes)
                            )
                        } else {
                            String::new()
                        };
                        match same {
                            Ok(()) => format!(
                                "same, unknown {}, left {left:?}",
                                count(Count::UnknownCall)
                            ),
                            Err(why) => format!(
                                "differs, unknown {}, left {left:?} {}{said}",
                                count(Count::UnknownCall),
                                if shows {
                                    format!("{why:?}")
                                } else {
                                    String::new()
                                }
                            ),
                        }
                    }));
                    let one = one.unwrap_or_else(|_| "PANICS".into());
                    says.lock().unwrap().push(format!("{:<34}{one}", case.name))
                }
            });
        }
    });
    let mut says = says.into_inner().unwrap();
    says.sort();
    println!("{}", says.join("\n"))
}
