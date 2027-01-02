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
    use carrick_ladder::named::{
        LEFT_OUT, NewCases, case_of, check_new_cases, never_run, new_cases,
    };
    use carrick_ladder::part::Part;
    use carrick_ladder::plant::{
        LONGER, Machines, OwnFiles, PrebuiltMode, PrebuiltScope, Ran, Report, SLOW, Schedule,
        Signer, Told, Took, UNDISTURBED, WAITS, build_jobs, build_ladder_kernels, build_tests,
        by_first_test, check, check_healthy, check_planted_rustflags, check_scheduled,
        every_mistake, forgotten, git_head, left_to_nobody, limit_of, listed, load_manifests,
        long_no_more, missing_from_compiled, needed_ladder_kernels, parts_missing, read_own_files,
        required_prebuilt_extras, resolve_prebuilt_mode, run_built, save_manifest, share,
        slow_no_more, test_uses_vm, undisturbed_no_more, watch, who_is_close,
    };
    use carrick_ladder::programs::TargetArch;
    use carrick_ladder::reach::{
        Asked, Change, Rule, Why, left_alone, named_in_vain, who_left_it_out,
    };
    use carrick_ladder::sources::{missing_somewhere, only_with, run_by_nobody};
    use carrick_wire::Planted;
    use std::{
        collections::{BTreeMap, BTreeSet},
        env,
        path::Path,
        process::Command,
        thread,
        time::{Duration, Instant},
    };

    /// Far longer than nearly any test takes, and [`limit_of`] knows the others. Each has a limit of its own, and says what it waited for.
    const LIMIT: HangLimit = HangLimit::secs(300);
    /// The compiler that has Miri. `scripts/miri.sh install` installs it.
    const NIGHTLY: &str = "+nightly-2026-12-22";
    /// The soft arm64 CPU's. A Linux on Arm has KVM only now and then, so the others stay with the Macs.
    const ARM_LINUX: &str = "aarch64-linux";
    const LIST_LIMIT: Duration = Duration::from_secs(60);

    let Asked {
        what: asked,
        since,
        all: try_all,
        near,
    } = match Asked::read(env::args().skip(1)) {
        Ok(asked) => asked,
        Err(why) => {
            eprintln!("mistakes.sh: {why}");
            return ExitCode::FAILURE;
        }
    };

    let all = every_mistake();

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let check_only = asked.as_deref() == Some("check");
    let need_tree = since.is_some() || matches!(asked.as_deref(), Some("list" | "check"));
    let OwnFiles {
        have_a_list,
        steps,
        night,
        tests,
        tree,
    } = match read_own_files(&root, need_tree) {
        Ok(files) => files,
        Err(why) => {
            eprintln!("mistakes.sh: {why}");
            return ExitCode::FAILURE;
        }
    };
    let mut wrong = forgotten(&have_a_list, &all);
    wrong.append(&mut misplaced(LANES, &all));
    wrong.append(&mut left_to_nobody(&all, &steps));
    wrong.append(&mut parts_missing(&steps, &night));
    wrong.append(&mut slow_no_more(&all, SLOW));
    wrong.append(&mut undisturbed_no_more(&all, UNDISTURBED));
    wrong.append(&mut long_no_more(&all, LONGER));
    wrong.append(&mut never_run(&all));
    wrong.append(&mut run_by_nobody(&tests, &all, &steps));
    wrong.append(&mut missing_somewhere(&tests, &all));
    wrong.append(&mut carrick_ladder::sources::in_the_wrong_company(
        &tests, &all,
    ));
    // A whole run tries each mistake, and so it says that anyway.
    if let Some(tree) = &tree {
        wrong.append(&mut named_in_vain(&all, &tests, tree))
    }
    let has_filter_args = asked.is_some() || since.is_some() || near || try_all;
    let prebuilt_mode = match resolve_prebuilt_mode(
        env::var_os("CARRICK_MISTAKES_PREBUILT_READ").as_deref(),
        env::var_os("CARRICK_MISTAKES_PREBUILT_WRITE").as_deref(),
        env::var_os("CARRICK_MISTAKES_PREBUILT_FILES").as_deref(),
        has_filter_args,
    ) {
        Ok(mode) => mode,
        Err(why) => {
            eprintln!("{why}");
            return ExitCode::FAILURE;
        }
    };
    let prebuilt_scope =
        match PrebuiltScope::parse(env::var_os("CARRICK_MISTAKES_PREBUILT_SCOPE").as_deref()) {
            Ok(scope) => scope,
            Err(why) => {
                eprintln!("{why}");
                return ExitCode::FAILURE;
            }
        };
    if prebuilt_scope != PrebuiltScope::All && !matches!(prebuilt_mode, PrebuiltMode::Write { .. })
    {
        eprintln!("CARRICK_MISTAKES_PREBUILT_SCOPE requires CARRICK_MISTAKES_PREBUILT_WRITE");
        return ExitCode::FAILURE;
    }
    let reached = since.as_deref().zip(tree.as_ref());
    let reached = reached.map(|(commit, tree)| -> Result<_, String> {
        let change = Change::since(commit, &root, &all)?;
        let reached = Rule::new(&tests, tree).reach(&all, &change);
        Ok((reached, change))
    });
    let (reached, change): (Option<Vec<Option<Why>>>, _) = match reached.transpose() {
        Ok(both) => both.unzip(),
        Err(why) => {
            eprintln!("mistakes.sh --since: {why}");
            return ExitCode::FAILURE;
        }
    };
    let far = |why: &Option<Why>| why.as_ref().is_some_and(|why| !why.is_near());
    let mut for_others: BTreeSet<&str> = BTreeSet::new();
    let reached = reached.map(|mut reached| {
        let its = all.iter().zip(&mut reached);
        for (mistake, why) in its.filter(|(_, why)| near && far(why)) {
            for_others.insert(mistake.name);
            *why = None
        }
        reached
    });
    // Whatever a batch brings has had this in its own pull request.
    let new = match &change {
        Some(change) if !try_all => change.programs(),
        _ => Vec::new(),
    };
    let alone = match &reached {
        Some(reached) if !try_all => left_alone(&all, reached, &tests),
        _ => Vec::new(),
    };
    // Without a commit it's empty, and then each of them is tried.
    let reached = reached.into_iter().flatten();
    let reached: BTreeMap<&str, Option<Why>> = all
        .iter()
        .map(|mistake| mistake.name)
        .zip(reached)
        .collect();
    let arch = TargetArch::host().expect("our programs run on this CPU");
    let is_left_out = |name: &str| reached.get(name).is_some_and(Option::is_none);
    let lane = LANES
        .iter()
        .find(|lane| asked.as_deref() == Some(lane.name));
    let part = asked.as_deref().and_then(Part::named);
    let part = part.filter(|part| matches!(part, Part::OneOf { .. }));
    match asked.as_deref() {
        None | Some("check") => {
            if check_only {
                if !wrong.is_empty() {
                    wrong.iter().for_each(|error| eprintln!("{error}"));
                    return ExitCode::FAILURE;
                }
                if since.is_some() {
                    print_reached(&reached, &alone, &new, arch);
                }
            }
        }
        // To compare two trees with. So each line says all of it, and it doesn't matter where the list is.
        Some("list") if since.is_some() => {
            print_reached(&reached, &alone, &new, arch);
            wrong.iter().for_each(|error| eprintln!("{error}"));
            return ExitCode::from(u8::from(!wrong.is_empty()));
        }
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
                cargo.args(["--", "--exact", "--nocapture", path]);
                match plant {
                    Some(name) => cargo.env("CARRICK_PLANTED", name),
                    None => cargo.env_remove("CARRICK_PLANTED"),
                };
                let ran = watch(cargo, LIMIT.time());
                for line in who_is_close(test, &ran, LIMIT.time()) {
                    println!("{line}")
                }
                ran.under_miri()
            };
            return outcome(all.len(), None, &check(&all, "miri", &run));
        }
        // `Asked` knows no others.
        Some(_) => assert!(lane.is_some() || part.is_some() || asked.as_deref() == Some(ARM_LINUX)),
    }
    // Only what shows nowhere else, or it would take hours.
    let on_arm_linux = asked.as_deref() == Some(ARM_LINUX);
    let mut all = all;
    all.retain(|mistake| !on_arm_linux || mistake.only_on == Some(ARM_LINUX));
    let whole = all.len();
    all.retain(|mistake| lane.is_none_or(|lane| lane.plants(mistake)));
    let could = all.len();
    let is_for_others = |mistake: &&Planted| !try_all && for_others.contains(mistake.name);
    let left_to_others = all.iter().filter(is_for_others).count();
    all.retain(|mistake| try_all || !is_left_out(mistake.name));
    let mut only = Vec::new();
    let note = |line: String| {
        if check_only {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    };
    if let Some(commit) = &since {
        let left = could - all.len() - left_to_others;
        if left + left_to_others > 0 {
            only.push(format!("change since {commit}"))
        }
        let of_all = |why: &&Why| matches!(why, Why::Everything(_));
        match reached.values().flatten().find(of_all) {
            Some(why) if left == 0 && !try_all => {
                note(format!("All {could} mistakes are tried: {why}."))
            }
            _ if try_all => note(format!(
                "All {could} mistakes are tried. A full run of a pull request would leave {} out, and a quick one more.",
                reached.values().filter(|why| why.is_none()).count()
            )),
            _ if left == 0 && left_to_others > 0 => {}
            Some(_) | None => note(format!(
                "{left} of {could} mistakes are left out, because we know each file that has changed, and none of them reaches these. \
                 `scripts/mistakes.sh list --since {commit}` names them, and says why the others are tried. A batch and the night try \
                 them all."
            )),
        }
    }
    if left_to_others > 0 {
        note(format!(
            "{LEFT_OUT}{left_to_others} planted mistakes that this change may reach. It isn't about them, nor about their tests. The \
             full set tries them"
        ))
    }
    let ours = part.unwrap_or(Part::All);
    let all = share(all, ours, SLOW);
    // The parts share these too.
    let alone = ours.of(alone);
    let NewCases {
        ours: mut new_ones,
        of_all,
    } = new_cases(&new, arch, ours);
    // Whoever tries only some mistakes tries only what these ask for.
    let is_named = |test| {
        all.iter()
            .any(|mistake| mistake.tests.iter().any(|by| by.test == test))
    };
    new_ones.retain(|new| (lane.is_none() && !on_arm_linux) || is_named(new.test));
    if all.is_empty() && since.is_none() {
        eprintln!("There is no mistake to try in {asked:?}");
        return ExitCode::FAILURE;
    }
    if all.is_empty() && alone.is_empty() && new_ones.is_empty() {
        if !check_only {
            println!("\nNOT A WHOLE RUN: this change can reach none of the mistakes in this part.");
        }
        return ExitCode::from(u8::from(!wrong.is_empty()));
    }
    only.extend(lane.map(|lane| format!("lane {}", lane.name)));
    only.extend(
        part.and(asked.as_deref())
            .map(|part| format!("part {part}")),
    );
    let only = (!only.is_empty()).then(|| only.join(", "));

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
        .map(|w| w.test)
        .chain(alone.iter().copied())
        .chain(new_ones.iter().map(|new| new.test))
        .map(|test| test.split_once(' ').expect("`package test::path`").0)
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

    if let Err(why) = check_planted_rustflags(env::var("RUSTFLAGS").ok().as_deref()) {
        eprintln!("{why}");
        return ExitCode::FAILURE;
    }

    let host_target = if cfg!(target_arch = "x86_64") {
        "x86_64-unknown-none"
    } else {
        "aarch64-unknown-none-softfloat"
    };

    let (binaries, mut prep_took) = if let PrebuiltMode::Read(ref manifest_paths) = prebuilt_mode {
        let verify_started = Instant::now();
        let commit = match git_head(&root) {
            Ok(commit) => commit,
            Err(why) => {
                eprintln!("{why}");
                return ExitCode::FAILURE;
            }
        };
        let required = required_prebuilt_extras(host_target);
        match load_manifests(&root, &commit, manifest_paths, &required) {
            Ok(binaries) => {
                let shown: Vec<String> = manifest_paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                println!(
                    "verified {} prebuilt test binaries for commit {commit} from {}",
                    binaries.len(),
                    shown.join(", ")
                );
                (binaries, verify_started.elapsed())
            }
            Err(why) => {
                eprintln!("{why}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        let packages: BTreeSet<&str> = packages
            .into_iter()
            .filter(|pkg| prebuilt_scope.includes_package(pkg))
            .collect();
        // A package has had this long to build and run a test since there is a runner. All of them build in one go.
        let build_limit = LIMIT.time() * packages.len().max(1) as u32;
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
        if let PrebuiltMode::Write {
            ref manifest,
            ref files,
        } = prebuilt_mode
        {
            let commit = match git_head(&root) {
                Ok(commit) => commit,
                Err(why) => {
                    eprintln!("{why}");
                    return ExitCode::FAILURE;
                }
            };
            let extra_paths: Vec<std::path::PathBuf> = if prebuilt_scope.includes_extras() {
                required_prebuilt_extras(host_target)
                    .into_iter()
                    .map(|rel| root.join(rel))
                    .collect()
            } else {
                Vec::new()
            };
            let extras: Vec<&Path> = extra_paths
                .iter()
                .map(std::path::PathBuf::as_path)
                .collect();
            if let Err(why) = save_manifest(
                &root,
                &commit,
                &extras,
                &binaries,
                manifest,
                files.as_deref(),
            ) {
                eprintln!("{why}");
                return ExitCode::FAILURE;
            }
            println!(
                "saved prebuilt manifest for commit {commit} to {} ({} binaries)",
                manifest.display(),
                binaries.len()
            );
            return ExitCode::SUCCESS;
        }
        (binaries, prep.build + prep.sign + prep.list)
    };

    let new_test_names: Vec<&str> = new_ones.iter().map(|n| n.test).collect();
    let missing = missing_from_compiled(&binaries, &all, &alone, &new_test_names, cpu);
    if !missing.is_empty() {
        for err in &missing {
            eprintln!("mistakes.sh: {err}");
        }
        return ExitCode::FAILURE;
    }
    if check_only {
        let checked = all
            .iter()
            .filter(|m| m.only_on.is_none_or(|only| only == cpu))
            .flat_map(|m| m.tests)
            .filter(|w| w.only_on.is_none_or(|only| only == cpu))
            .count()
            + alone.len()
            + new_test_names.len();
        eprintln!("mistakes.sh check: all {checked} witness test(s) exist in the compiled list.");
        return ExitCode::SUCCESS;
    }

    if !matches!(prebuilt_mode, PrebuiltMode::Read(_)) {
        let chosen_tests = all
            .iter()
            .filter(|m| m.only_on.is_none_or(|only| only == cpu))
            .flat_map(|m| m.tests)
            .filter(|w| w.only_on.is_none_or(|only| only == cpu))
            .map(|w| w.test)
            .chain(alone.iter().copied())
            .chain(new_ones.iter().map(|new| new.test));
        let kernels = needed_ladder_kernels(&binaries, chosen_tests);
        if !kernels.is_empty() {
            let kernel_limit = LIMIT.time() * 2;
            let took =
                match build_ladder_kernels(&root, &cargo, host_target, &kernels, kernel_limit) {
                    Ok(took) => took,
                    Err(why) => {
                        eprintln!("{why}");
                        return ExitCode::FAILURE;
                    }
                };
            let names: Vec<&str> = kernels.into_iter().collect();
            println!(
                "built {} kernel(s) ({}) for {host_target} in {:.2}s",
                names.len(),
                names.join(", "),
                took.as_secs_f64(),
            );
            prep_took += took;
        }
    }

    let workers = thread::available_parallelism().map_or(1, usize::from);
    let machines = Machines::on(env::consts::OS);
    let is_vm = |test: &'static str| test_uses_vm(&binaries, test);
    let run = |test: &str, plant: Option<&str>| -> Ran {
        let its = plant.and_then(|name| all.iter().find(|mistake| mistake.name == name));
        let its = its.and_then(|mistake| mistake.tests.iter().find(|by| by.test == test));
        let case = its.and_then(case_of);
        let told = Told {
            plant,
            case,
            jobs: build_jobs(&all, test),
        };
        run_built(
            &binaries,
            test,
            told,
            &cargo,
            &[],
            limit_of(test, LIMIT.time()),
        )
    };
    // All places of one case may take longer than some of all: `everywhere` in tests/stumble.rs.
    let its_limit = LIMIT.time() * 4;
    let say = |line: &str| println!("{line}");
    let mut broken = check_new_cases(&new_ones, say, |new| {
        run_built(
            &binaries,
            new.test,
            Told {
                case: Some(new.case),
                ..Told::default()
            },
            &cargo,
            &[],
            its_limit,
        )
    });
    broken.extend(check_healthy(&alone, &run));
    let mut report = if !broken.is_empty() || all.is_empty() {
        Report {
            not_tried: all.len(),
            errors: broken,
            ..Report::default()
        }
    } else {
        let schedule = Schedule {
            cpu,
            workers,
            machines,
            on_github: carrick_ladder::directly::is_possible(),
            is_vm: &is_vm,
        };
        check_scheduled(&all, &schedule, &run)
    };
    let wall = started.elapsed();
    // So that everybody sees if the rule gets worse: this one has come through the pull request's own checks.
    if try_all {
        for error in &mut report.errors {
            let its = error
                .split_once(": ")
                .and_then(|(name, _)| reached.get(name));
            if let Some(more) = its.and_then(|why| who_left_it_out(why.as_ref())) {
                *error += &format!("\n{more}")
            }
        }
    }
    report.errors.append(&mut wrong);
    report.new_cases = (new_ones.len(), of_all);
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
        "\nPhases ({workers} workers): prep {:.2}s  nothing planted {:.2}s ({} runs)  planted: non-VM parallel {:.2}s ({} runs)  VM {:.2}s ({} runs, up to {} at a time)  VM waits {:.2}s ({} runs)",
        prep_took.as_secs_f64(),
        report.phases.healthy.as_secs_f64(),
        report.phases.healthy_runs,
        report.phases.non_vm_parallel.as_secs_f64(),
        report.phases.non_vm_runs,
        report.phases.vm_serial.as_secs_f64(),
        report.phases.vm_serial_runs,
        machines.0,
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
            "\nSLOW      {name} took {took:.1?}. If it only waits, its list should say `only_waits`. If it only builds, it belongs into `tests/only_builds.rs`."
        );
    }
    for (name, took) in &report.hardly_waited {
        println!(
            "\nQUICK     {name} says `only_waits`, and ended after {took:.1?}, not {WAITS:?} or more."
        );
    }
    outcome(whole, part, &report)
}

/// Prints the per-mistake reachability, healthy tests, and new cases in the exact format shared by
/// `mistakes.sh list --since` and `mistakes.sh check --since`.
#[cfg(carrick_planted)]
fn print_reached(
    reached: &std::collections::BTreeMap<&str, Option<carrick_ladder::reach::Why>>,
    alone: &[&str],
    new: &[&str],
    arch: carrick_ladder::programs::TargetArch,
) {
    use carrick_ladder::named::{NewCase, new_cases};
    use carrick_ladder::part::Part;
    for (name, why) in reached {
        match why {
            Some(why) => println!("try     {name}: {why}"),
            None => println!("leave   {name}"),
        }
    }
    alone.iter().for_each(|test| println!("healthy {test}"));
    for NewCase { test, case } in new_cases(new, arch, Part::All).ours {
        println!("new     {test}, {case}")
    }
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
        Some((only, tried)) => println!("\n{}", report.of_a_part(only, tried, whole)),
    }
    let expected = only.map_or(whole, |(_, tried)| tried);
    if let Err(why) = carrick_ladder::plant::check_tried_count(expected, report) {
        eprintln!("\n{why}");
        return ExitCode::FAILURE;
    }
    if report.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
