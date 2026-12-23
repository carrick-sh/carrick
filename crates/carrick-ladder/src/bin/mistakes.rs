//! Plants every mistake that our crates list, and wants their tests to notice. `scripts/mistakes.sh`
//! builds it, and the guests, as it needs them.
use std::process::ExitCode;

#[cfg(not(carrick_planted))]
fn main() -> ExitCode {
    eprintln!("There are no mistakes in this build. Run scripts/mistakes.sh");
    ExitCode::FAILURE
}

#[cfg(carrick_planted)]
fn main() -> ExitCode {
    use carrick_ladder::plant::{
        Ran, Schedule, Signer, Took, WAITS, build_tests, check, check_scheduled, forgotten,
        left_to_nobody, listed, run_built, test_uses_vm, watch,
    };
    use carrick_wire::Planted;
    use std::{
        collections::{BTreeMap, BTreeSet},
        env, fs,
        path::Path,
        process::Command,
        thread,
        time::{Duration, Instant},
    };

    /// Far longer than any test takes. Each has a limit of its own, and says what it waited for.
    const LIMIT: Duration = Duration::from_secs(300);
    /// The compiler that has Miri. `checks.yml` installs it.
    const NIGHTLY: &str = "+nightly-2026-12-22";
    const LIST_LIMIT: Duration = Duration::from_secs(60);

    /// Planted VM runs that genuinely wait until their test's timeout and cannot detect the mistake
    /// sooner without weakening the test, paired with the host CPU cores measured while waiting.
    /// They wait together once all others have run alone, and so do their tests before that, with nothing planted.
    /// One that isn't here runs alone. If it takes long, the runner names it at its end.
    const VM_WAITS: &[(&str, usize)] = &[
        // Measured on x86_64 KVM: 0.00 cores (blocked / halted).
        ("carrick_kernel::LooksThenClears", 0),
        ("carrick_kernel::NobodyRings", 0),
        ("carrick::ReplyDoesntInterrupt", 0),
        ("carrick::ReplyWakesTheFirst", 0),
        ("carrick::StartHasNoEnd", 0),
        ("carrick::CopiesUnderTheLock", 0),
        ("carrick::FullPipeStopsEverybody", 0),
        ("carrick::NobodyHurries", 0),
        ("carrick::OurOutputIsAPipe", 0),
        ("carrick::TheDeadWaitForAReader", 0),
        ("carrick::ReadersFindNoEnd", 0),
        ("carrick::NobodyReadsAndNobodyKnows", 0),
        ("carrick::WaitsForWhoeverHasGone", 0),
        ("carrick::AChildHoldsUpTheEnd", 0),
        ("carrick::CutWaitsForTheWrite", 0),
        ("carrick::TheEndWaitsForAHang", 0),
        ("carrick::GivingUpWaitsForTheKernel", 0),
        ("carrick::NobodyCatchesTheLastStep", 0),
        ("carrick::PanicsInSilence", 0),
        // Measured on x86_64 KVM: 1.00 core (one spinning guest or host loop).
        ("carrick::SlotGivenBackLate", 1),
        ("carrick::CloseWaitsForAReader", 1),
        ("carrick::AnAnswerWaitsForAReader", 1),
        ("carrick::AnOrphanedLine", 1),
        ("carrick::WaitsForThePipesEnd", 1),
        ("carrick_kernel::QueueDoesntWake", 1),
        ("carrick_kernel::NudgeWakesNobody", 1),
        ("carrick_kernel::OnlyItsFirstCpuIsKnown", 1),
        ("carrick_kernel::HostErrorForgotten", 1),
        ("carrick_kernel::FaultEndsNobody", 1),
        ("carrick_kernel::ProgramHidesTheClock", 1),
        ("carrick_kernel::RungAlarmStaysSet", 1),
        // Measured on x86_64 KVM: 2.00 cores (peer flood + host drain).
        ("carrick::RingNeverEnds", 2),
    ];

    let all = [
        carrick::mistakes::MISTAKES,
        carrick_bare::mistakes::MISTAKES,
        carrick_cpu_arm64::mistakes::MISTAKES,
        carrick_cpu_x86::mistakes::MISTAKES,
        carrick_guest_linux::mistakes::MISTAKES,
        carrick_kernel::mistakes::MISTAKES,
        carrick_kvm::mistakes::MISTAKES,
        carrick_ladder::mistakes::MISTAKES,
        carrick_linux_abi::mistakes::MISTAKES,
        carrick_machine::mistakes::MISTAKES,
        carrick_mem::mistakes::MISTAKES,
        carrick_soft::mistakes::MISTAKES,
        carrick_soft_arm64::mistakes::MISTAKES,
        carrick_soft_x86::mistakes::MISTAKES,
        carrick_sync::mistakes::MISTAKES,
        carrick_wire::mistakes::MISTAKES,
        loom::mistakes::MISTAKES,
    ]
    .concat();

    // Only what shows nowhere else, or it would take hours.
    let (cpu, tried) = match env::args().nth(1).as_deref() {
        None => (env::consts::ARCH, all.clone()),
        // The soft CPU's. A Linux on Arm has KVM only now and then, so the others stay with the Macs.
        Some("aarch64-linux") => {
            const HERE: &str = "aarch64-linux";
            let only = |mistake: &&Planted| mistake.only_on == Some(HERE);
            (HERE, all.iter().filter(only).copied().collect())
        }
        // To compare two trees with. So each line says all of it, and it doesn't matter where the list is.
        Some("list") => {
            print!("{}", listed(&all));
            return ExitCode::SUCCESS;
        }
        Some("miri") => {
            let only = |mistake: &Planted| mistake.only_on == Some("miri");
            let all: Vec<_> = all.into_iter().filter(only).collect();
            // As CI runs it, but for its name.
            let run = |test: &str, plant: Option<&str>| -> Ran {
                let (package, path) = test.split_once(' ').expect("`package test::path`");
                let mut cargo = Command::new("cargo");
                let flags = "-Zmiri-ignore-leaks -Zmiri-env-forward=CARRICK_PLANTED";
                cargo.env("MIRIFLAGS", flags).args([NIGHTLY, "miri"]);
                cargo.args(["test", "--locked", "--no-fail-fast", "--tests", "-p"]);
                cargo.args([package, "--", "--exact", path]);
                match plant {
                    Some(name) => cargo.env("CARRICK_PLANTED", name),
                    None => cargo.env_remove("CARRICK_PLANTED"),
                };
                watch(cargo, LIMIT).under_miri()
            };
            return outcome(all.len(), &check(&all, "miri", &run));
        }
        Some(other) => {
            eprintln!(
                "mistakes.sh knows `aarch64-linux`, `list`, `miri`, or nothing at all, and not {other:?}"
            );
            return ExitCode::FAILURE;
        }
    };

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = env::var("CARGO").unwrap_or_else(|_| env!("CARGO").to_owned());
    let packages: BTreeSet<&str> = tried
        .iter()
        .filter(|m| m.only_on.is_none_or(|only| only == cpu))
        .flat_map(|m| m.tests)
        .map(|w| w.test.split_once(' ').expect("`package test::path`").0)
        .collect();

    let started = Instant::now();
    #[cfg(target_os = "macos")]
    let sign_script = root.join("scripts/run-signed.sh");
    #[cfg(target_os = "macos")]
    let sign_fn = |exe: &Path| -> Result<(), String> {
        let out = Command::new("sh")
            .arg(&sign_script)
            .args(["--sign-only"])
            .arg(exe)
            .output()
            .map_err(|why| format!("sign {}: {why}", exe.display()))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "signing {} failed:\n{}{}",
                exe.display(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ))
        }
    };
    #[cfg(target_os = "macos")]
    let sign: Option<Signer<'_>> = Some(&sign_fn);
    #[cfg(not(target_os = "macos"))]
    let sign: Option<Signer<'_>> = None;

    // A package has had this long to build and run a test since there is a runner. All of them build in one go.
    let build_limit = LIMIT * packages.len() as u32;
    let built = build_tests(&root, &packages, &cargo, build_limit, LIST_LIMIT, sign);
    let (binaries, prep) = match built {
        Ok(built) => built,
        Err(why) => {
            eprintln!("{why}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "built {} test binaries ({} link a hypervisor) for {} packages in {:.2}s (signed in {:.2}s, listed {} tests in {:.2}s)",
        prep.binaries,
        prep.vm_binaries,
        packages.len(),
        prep.build.as_secs_f64(),
        prep.sign.as_secs_f64(),
        prep.tests,
        prep.list.as_secs_f64(),
    );

    let workers = thread::available_parallelism().map_or(1, usize::from);
    let is_vm = |test: &'static str| test_uses_vm(&binaries, test);
    let wait_cores = |name: &'static str| {
        VM_WAITS
            .iter()
            .find_map(|&(known, cores)| (known == name).then_some(cores))
    };
    let run = |test: &str, plant: Option<&str>| -> Ran {
        run_built(&binaries, test, plant, &cargo, &[], LIMIT)
    };
    let mut report = check_scheduled(
        &tried,
        &Schedule {
            cpu,
            workers,
            is_vm: &is_vm,
            wait_cores: &wait_cores,
        },
        &run,
    );
    let wall = started.elapsed();

    for &(name, _) in VM_WAITS {
        if !all.iter().any(|m| m.name == name) {
            report
                .errors
                .push(format!("VM_WAITS lists unknown mistake {name}"));
        }
    }

    let have_a_list: BTreeSet<String> = ["crates", "third_party"]
        .iter()
        .flat_map(|dir| fs::read_dir(root.join(dir)).expect("our crates"))
        .map(|krate| krate.expect("a crate"))
        .filter(|krate| krate.path().join("src/mistakes.rs").exists())
        .map(|krate| krate.file_name().into_string().expect("a crate's name"))
        .collect();
    report.errors.append(&mut forgotten(&have_a_list, &all));
    let steps = fs::read_to_string(root.join(".github/workflows/checks.yml"));
    let steps = steps.expect("what CI does");
    report.errors.extend(left_to_nobody(&all, &steps));

    let mut slowest = report.took.clone();
    slowest.sort_by(|a, b| b.wall.cmp(&a.wall).then_with(|| a.name.cmp(b.name)));
    println!("\nTen slowest mistakes:");
    for took in slowest.iter().take(10) {
        let tag = if took.compiled { " [built]" } else { "" };
        println!(
            "  {:>7.2}s  {:<52} healthy {:>6.2}s  planted {:>6.2}s  test {:>6.2}s  outside {:>6.2}s  cargo {:>6.2}s  build {:>6.2}s{tag}",
            took.wall.as_secs_f64(),
            took.name,
            took.healthy.as_secs_f64(),
            took.planted.as_secs_f64(),
            took.test.as_secs_f64(),
            took.outside_test().as_secs_f64(),
            took.cargo_warm.as_secs_f64(),
            took.build.as_secs_f64(),
        );
    }

    let mut by_crate: BTreeMap<&str, (usize, Took)> = BTreeMap::new();
    let mut total = Took::default();
    for took in &report.took {
        let krate = took.name.split_once("::").map_or(took.name, |(k, _)| k);
        let entry = by_crate.entry(krate).or_default();
        entry.0 += 1;
        entry.1.runs += took.runs;
        entry.1.wall += took.wall;
        entry.1.healthy += took.healthy;
        entry.1.planted += took.planted;
        entry.1.test += took.test;
        entry.1.build += took.build;
        entry.1.cargo_warm += took.cargo_warm;
        total.runs += took.runs;
        total.wall += took.wall;
        total.healthy += took.healthy;
        total.planted += took.planted;
        total.test += took.test;
        total.build += took.build;
        total.cargo_warm += took.cargo_warm;
    }
    let mut crates: Vec<_> = by_crate.into_iter().collect();
    crates.sort_by(|a, b| b.1.1.wall.cmp(&a.1.1.wall).then_with(|| a.0.cmp(b.0)));
    println!("\nSum by crate:");
    for (krate, (count, took)) in crates {
        println!(
            "  {:>7.2}s  {:<22} ({:>3}, {:>3} runs)  healthy {:>6.2}s  planted {:>6.2}s  test {:>6.2}s  outside {:>6.2}s  cargo {:>6.2}s  build {:>6.2}s",
            took.wall.as_secs_f64(),
            krate,
            count,
            took.runs,
            took.healthy.as_secs_f64(),
            took.planted.as_secs_f64(),
            took.test.as_secs_f64(),
            took.outside_test().as_secs_f64(),
            took.cargo_warm.as_secs_f64(),
            took.build.as_secs_f64(),
        );
    }
    println!(
        "\nPhases ({workers} workers): prep {:.2}s  non-VM parallel {:.2}s ({} runs)  VM serial {:.2}s ({} runs)  VM waits: healthy {:.2}s ({} runs), planted {:.2}s ({} runs)",
        (prep.build + prep.sign + prep.list).as_secs_f64(),
        report.phases.non_vm_parallel.as_secs_f64(),
        report.phases.non_vm_runs,
        report.phases.vm_serial.as_secs_f64(),
        report.phases.vm_serial_runs,
        report.phases.vm_waits_healthy.as_secs_f64(),
        report.phases.vm_waits_healthy_runs,
        report.phases.vm_waits_planted.as_secs_f64(),
        report.phases.vm_waits_planted_runs,
    );
    println!(
        "Totals ({} runs): wall {:.2}s  sum {:.2}s  healthy {:.2}s  planted {:.2}s  test {:.2}s  outside {:.2}s  cargo {:.2}s  build {:.2}s",
        total.runs,
        wall.as_secs_f64(),
        total.wall.as_secs_f64(),
        total.healthy.as_secs_f64(),
        total.planted.as_secs_f64(),
        total.test.as_secs_f64(),
        total.outside_test().as_secs_f64(),
        total.cargo_warm.as_secs_f64(),
        total.build.as_secs_f64(),
    );

    for (name, took) in &report.slow_alone {
        println!(
            "\nSLOW      {name} took {took:.1?} alone. If it only waits, VM_WAITS is the place for it."
        );
    }
    for (name, took) in &report.hardly_waited {
        println!(
            "\nQUICK     {name} is in VM_WAITS, and ended after {took:.1?}, not {WAITS:?} or more."
        );
    }
    outcome(all.len(), &report)
}

/// What is wrong, and the sum. The last line is the same for every way to run.
#[cfg(carrick_planted)]
fn outcome(tried: usize, report: &carrick_ladder::plant::Report) -> ExitCode {
    for error in &report.errors {
        eprintln!("\n{error}");
    }
    println!("\nOf {tried}: {report}");
    if report.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
