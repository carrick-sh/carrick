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
    use carrick_bare::HangLimit;
    use carrick_ladder::lanes::{LANES, misplaced};
    use carrick_ladder::part::Part;
    use carrick_ladder::plant::{
        Ran, SLOW, Schedule, Signer, Took, WAITS, build_tests, by_first_test, check,
        check_scheduled, forgotten, left_to_nobody, listed, parts_missing, run_built, share,
        slow_no_more, test_uses_vm, watch,
    };
    use carrick_ladder::sources::{missing_somewhere, only_with, run_by_nobody, tests_in};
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
    const LIMIT: HangLimit = HangLimit::secs(300);
    /// The compiler that has Miri. `scripts/miri.sh install` installs it.
    const NIGHTLY: &str = "+nightly-2026-12-22";
    /// The soft arm64 CPU's. A Linux on Arm has KVM only now and then, so the others stay with the Macs.
    const ARM_LINUX: &str = "aarch64-linux";
    const LIST_LIMIT: Duration = Duration::from_secs(60);

    let all = [
        carrick::mistakes::MISTAKES,
        carrick_bare::mistakes::MISTAKES,
        carrick_cpu_arm64::mistakes::MISTAKES,
        carrick_cpu_model::mistakes::MISTAKES,
        carrick_cpu_x86::mistakes::MISTAKES,
        carrick_files::mistakes::MISTAKES,
        carrick_guest_linux::mistakes::MISTAKES,
        carrick_hvf::mistakes::MISTAKES,
        carrick_kernel::mistakes::MISTAKES,
        carrick_kvm::mistakes::MISTAKES,
        carrick_ladder::mistakes::MISTAKES,
        carrick_linux::mistakes::MISTAKES,
        carrick_linux_abi::mistakes::MISTAKES,
        carrick_machine::mistakes::MISTAKES,
        carrick_mem::mistakes::MISTAKES,
        carrick_oci::mistakes::MISTAKES,
        carrick_soft::mistakes::MISTAKES,
        carrick_soft_arm64::mistakes::MISTAKES,
        carrick_soft_x86::mistakes::MISTAKES,
        carrick_sync::mistakes::MISTAKES,
        carrick_wire::mistakes::MISTAKES,
        loom::mistakes::MISTAKES,
    ]
    .concat()
    .concat();

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let has_a_list =
        |src: &Path| src.join("mistakes.rs").exists() || src.join("mistakes/mod.rs").exists();
    let have_a_list: BTreeSet<String> = ["crates", "third_party"]
        .iter()
        .flat_map(|dir| fs::read_dir(root.join(dir)).expect("our crates"))
        .map(|krate| krate.expect("a crate"))
        .filter(|krate| has_a_list(&krate.path().join("src")))
        .map(|krate| krate.file_name().into_string().expect("a crate's name"))
        .collect();
    let mut wrong = forgotten(&have_a_list, &all);
    wrong.append(&mut misplaced(LANES, &all));
    let steps = fs::read_to_string(root.join(".github/workflows/checks.yml"));
    let steps = steps.expect("what CI does");
    wrong.append(&mut left_to_nobody(&all, &steps));
    wrong.append(&mut parts_missing(&steps));
    wrong.append(&mut slow_no_more(&all, SLOW));
    let tests = tests_in(&root).expect("our own tests");
    wrong.append(&mut run_by_nobody(&tests, &all, &steps));
    wrong.append(&mut missing_somewhere(&tests, &all));

    let asked = env::args().nth(1);
    let lane = LANES
        .iter()
        .find(|lane| asked.as_deref() == Some(lane.name));
    let part = asked.as_deref().and_then(Part::named);
    let part = part.filter(|part| matches!(part, Part::OneOf { .. }));
    match asked.as_deref() {
        None => {}
        Some(_) if lane.is_some() || part.is_some() || asked.as_deref() == Some(ARM_LINUX) => {}
        // To compare two trees with. So each line says all of it, and it doesn't matter where the list is.
        Some("list") => {
            print!("{}", listed(&all));
            wrong.iter().for_each(|error| eprintln!("{error}"));
            return ExitCode::from(u8::from(!wrong.is_empty()));
        }
        // Only what shows nowhere else, or it would take hours.
        Some("miri") => {
            let only = |mistake: &Planted| mistake.only_on == Some("miri");
            let all: Vec<_> = all.into_iter().filter(only).collect();
            // As CI runs it, but for its name.
            let run = |test: &str, plant: Option<&str>| -> Ran {
                let (package, path) = test.split_once(' ').expect("`package test::path`");
                let mut cargo = Command::new("cargo");
                let flags = "-Zmiri-ignore-leaks -Zmiri-env-forward=CARRICK_PLANTED";
                cargo.env("MIRIFLAGS", flags).args([NIGHTLY, "miri"]);
                cargo.args(["test", "--locked", "--no-fail-fast", "-p", package]);
                cargo.args(only_with(&tests, test));
                cargo.args(["--", "--exact", path]);
                match plant {
                    Some(name) => cargo.env("CARRICK_PLANTED", name),
                    None => cargo.env_remove("CARRICK_PLANTED"),
                };
                watch(cargo, LIMIT.time()).under_miri()
            };
            return outcome(all.len(), None, &check(&all, "miri", &run));
        }
        Some(other) => {
            let lanes: Vec<_> = LANES.iter().map(|lane| lane.name).collect();
            let lanes = lanes.join(", ");
            eprintln!(
                "mistakes.sh knows `list`, `miri`, `{ARM_LINUX}`, a lane ({lanes}), a part as `1/8`, or nothing at all, and not {other:?}"
            );
            return ExitCode::FAILURE;
        }
    }
    // Only what shows nowhere else, or it would take hours.
    let on_arm_linux = asked.as_deref() == Some(ARM_LINUX);
    let mut all = all;
    all.retain(|mistake| !on_arm_linux || mistake.only_on == Some(ARM_LINUX));
    let whole = all.len();
    all.retain(|mistake| lane.is_none_or(|lane| lane.plants(mistake)));
    let all = share(all, part.unwrap_or(Part::All), SLOW);
    if all.is_empty() {
        eprintln!("There is no mistake to try in {asked:?}");
        return ExitCode::FAILURE;
    }
    let only = lane.map(|lane| format!("lane {}", lane.name));
    let only = only.or_else(|| Some(format!("part {}", part.and(asked.as_deref())?)));

    let cpu = if on_arm_linux {
        ARM_LINUX
    } else {
        env::consts::ARCH
    };
    let cargo = env::var("CARGO").unwrap_or_else(|_| env!("CARGO").to_owned());
    let packages: BTreeSet<&str> = all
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
    let build_limit = LIMIT.time() * packages.len() as u32;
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
    let run = |test: &str, plant: Option<&str>| -> Ran {
        run_built(&binaries, test, plant, &cargo, &[], LIMIT.time())
    };
    let mut report = check_scheduled(
        &all,
        &Schedule {
            cpu,
            workers,
            is_vm: &is_vm,
        },
        &run,
    );
    let wall = started.elapsed();

    report.errors.append(&mut wrong);
    let part = only.as_deref().map(|only| (only, all.len()));
    if report.not_tried > 0 {
        println!(
            "\nA test doesn't pass with nothing planted. So the run ends after {:.2}s, and nobody has planted any of {} mistakes.",
            wall.as_secs_f64(),
            report.not_tried
        );
        return outcome(whole, part, &report);
    }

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

    // What `SLOW` says, as it is on this machine.
    println!("\nThe slowest first tests, with all mistakes that name them first:");
    for (first, took) in by_first_test(&all, &report.took).iter().take(30) {
        println!("  {:>7.2}s  {first}", took.as_secs_f64());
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
        "\nPhases ({workers} workers): prep {:.2}s  nothing planted {:.2}s ({} runs)  planted: non-VM parallel {:.2}s ({} runs)  VM serial {:.2}s ({} runs)  VM waits {:.2}s ({} runs)",
        (prep.build + prep.sign + prep.list).as_secs_f64(),
        report.phases.healthy.as_secs_f64(),
        report.phases.healthy_runs,
        report.phases.non_vm_parallel.as_secs_f64(),
        report.phases.non_vm_runs,
        report.phases.vm_serial.as_secs_f64(),
        report.phases.vm_serial_runs,
        report.phases.vm_waits.as_secs_f64(),
        report.phases.vm_waits_runs,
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
            "\nSLOW      {name} took {took:.1?} alone. If it only waits, its list should say `only_waits`."
        );
    }
    for (name, took) in &report.hardly_waited {
        println!(
            "\nQUICK     {name} says `only_waits`, and ended after {took:.1?}, not {WAITS:?} or more."
        );
    }
    outcome(whole, part, &report)
}

/// What is wrong, and the sum. The last line is the same for every way to run, but for a single lane or part: whoever looks
/// for a whole run mustn't take that for one.
#[cfg(carrick_planted)]
fn outcome(
    whole: usize,
    only: Option<(&str, usize)>,
    report: &carrick_ladder::plant::Report,
) -> ExitCode {
    for error in &report.errors {
        eprintln!("\n{error}");
    }
    match only {
        None => println!("\nOf {whole}: {report}"),
        Some((only, tried)) => println!(
            "\nNOT A WHOLE RUN, only the {only}: {tried} of {whole} mistakes. {} noticed, {} left out for another \
             CPU, {} wrong. The other {} belong to others, and a landing tries them.",
            report.noticed.len(),
            report.left_out.len(),
            report.errors.len(),
            whole - tried,
        ),
    }
    if report.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
