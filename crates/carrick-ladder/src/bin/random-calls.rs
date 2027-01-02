//! Runs random sequences of system calls on real Linux and carrick, shrinking any differences (#5193).
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use carrick_ladder::folder::Folder;
    use carrick_ladder::random::{
        CompareResult, Mismatch, NativeResult, OutcomeStatus, PlayRunner, Reader, RuleCounts,
        compare_outcomes_for_linux, generate_pipes, host_linux_is_before_7,
        night::{FIRST, Log, PADDING, answer, first_number},
        shrink,
    };
    use std::{
        collections::BTreeSet,
        env,
        ffi::OsStr,
        process::ExitCode,
        time::{Duration, Instant},
    };

    let mut start_seed: u64 = 1;
    // Whose key it is encrypted with, if the first number is random.
    let mut key = None;
    let mut count: u64 = 1000;
    let mut max_diffs: usize = 20;
    let mut seconds: Option<u64> = None;
    let mut strict = false;
    let mut prove_planted = false;
    // Whoever forgets the word shows too little, and never too much.
    let mut reader = Reader::Anybody;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--prove-planted" => {
                prove_planted = true;
            }
            "--build-play" => {
                use carrick_ladder::programs::{self, ProgramKind, Spec, TargetArch};
                for name in ["play", "pipe_efault"] {
                    let spec = Spec {
                        name,
                        kind: ProgramKind::Linux,
                    };
                    let dir = std::env::temp_dir()
                        .join(format!("carrick-build-{name}-{}", std::process::id()));
                    let _ = std::fs::create_dir_all(&dir);
                    for arch in TargetArch::ALL {
                        let bytes = programs::build(&spec, arch, &dir).expect("build program");
                        let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                            .join("programs")
                            .join(format!("{name}.{}", arch.name()));
                        std::fs::write(&out, &bytes).expect("write program binary");
                        eprintln!("wrote {} ({} bytes)", out.display(), bytes.len());
                    }
                    let _ = std::fs::remove_dir_all(&dir);
                }
                return ExitCode::SUCCESS;
            }
            "--seed" => {
                if let Some(v) = args.next() {
                    start_seed = v.parse().expect("u64 seed");
                }
            }
            "--random-first" => {
                key = args.next();
                if key.is_none() {
                    eprintln!("--random-first needs the file of a public key");
                    return ExitCode::FAILURE;
                }
            }
            "--count" => {
                if let Some(v) = args.next() {
                    count = v.parse().expect("u64 count");
                }
            }
            "--max-diffs" => {
                if let Some(v) = args.next() {
                    max_diffs = v.parse().expect("usize max-diffs");
                }
            }
            "--seconds" => {
                if let Some(v) = args.next() {
                    seconds = Some(v.parse().expect("u64 seconds"));
                }
            }
            // Only on a machine of our own: then the log also says how the kernel was stopped.
            "--ours" => {
                reader = Reader::Us;
            }
            "--strict" => {
                strict = true;
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    if prove_planted {
        use carrick_ladder::random::{PLANTED_BUDGET, PLANTED_MISTAKES, PLANTED_STOP};
        let exe = env::current_exe().expect("current exe");
        let parse_diffs = |stderr: &str| -> Option<usize> {
            stderr.lines().rev().find_map(|line| {
                let rest = line.split("diffs=").nth(1)?;
                let num = rest.split_whitespace().next()?;
                num.parse::<usize>().ok()
            })
        };
        let budget_str = PLANTED_BUDGET.to_string();
        let mut base_args = vec![
            "--seed",
            "1",
            "--count",
            budget_str.as_str(),
            "--max-diffs",
            "1",
        ];
        if strict {
            base_args.push("--strict");
        }
        // 1. Healthy run first: must exit 0 and report diffs=0.
        let healthy = std::process::Command::new(&exe)
            .env_remove("CARRICK_PLANTED")
            .args(&base_args)
            .output()
            .expect("spawn healthy random-calls");
        let healthy_err = String::from_utf8_lossy(&healthy.stderr);
        if !healthy.status.success() || parse_diffs(&healthy_err) != Some(0) {
            eprintln!(
                "FAIL: healthy run was NOT green (status={:?}):\n{}\n{}",
                healthy.status,
                String::from_utf8_lossy(&healthy.stdout),
                healthy_err
            );
            return ExitCode::FAILURE;
        }
        eprintln!("OK: healthy run green across {PLANTED_BUDGET} seeds");

        // 2. Each planted mistake must exit non-zero AND report at least one real difference.
        for &mistake in PLANTED_MISTAKES {
            let out = std::process::Command::new(&exe)
                .env("CARRICK_PLANTED", mistake)
                .args(&base_args)
                // This mistake is ours and public. So is a stop that it makes.
                .arg("--ours")
                .output()
                .expect("spawn random-calls");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let diffs = parse_diffs(&stderr).unwrap_or(0);
            let has_mismatch = stdout.contains("=== MISMATCH seed=");
            if out.status.success() || diffs == 0 || !has_mismatch {
                eprintln!(
                    "FAIL: {mistake} did NOT report a difference within {PLANTED_BUDGET} seeds (status={:?}, diffs={diffs}, has_mismatch={has_mismatch})! (Note: --prove-planted requires a planted build: CARGO_TARGET_DIR=$PWD/target/planted RUSTFLAGS=\"--cfg carrick_planted\")\n{stdout}\n{stderr}",
                    out.status
                );
                return ExitCode::FAILURE;
            }
            eprintln!("OK: caught {mistake} (diffs={diffs})");
        }
        // 3. A stop of the kernel is noticed, and the log has that one sentence, after the line with the first number. Cargo's own lines about the
        // kernel's build may stand beside it. The key is one of our own, so that the number can be looked for.
        let room = Folder::new("night").expect("a folder");
        let [ours, public] = ["ours", "public"].map(|name| room.join(name));
        let openssl = |args: &[&OsStr], input: &[u8]| {
            answer(std::process::Command::new("openssl").args(args), input).expect("openssl")
        };
        let makes = ["genpkey", "-algorithm", "RSA", "-out"].map(OsStr::new);
        openssl(&[&makes[..], &[ours.as_os_str()]].concat(), b"");
        let shows = ["pkey", "-pubout", "-in"].map(OsStr::new);
        let its = [ours.as_os_str(), OsStr::new("-out"), public.as_os_str()];
        openssl(&[&shows[..], &its].concat(), b"");
        let out = std::process::Command::new(&exe)
            .env("CARRICK_PLANTED", PLANTED_STOP)
            .args(&base_args[2..])
            .arg("--random-first")
            .arg(&public)
            .output()
            .expect("spawn random-calls");
        let [stdout, stderr] = [&out.stdout, &out.stderr].map(|said| String::from_utf8_lossy(said));
        let lines: Vec<_> = stdout.lines().collect();
        let is_one = matches!(lines[..], [line, stop] if line.starts_with(FIRST) && stop.starts_with("the kernel stopped"));
        let base64 = lines.first().and_then(|line| line.strip_prefix(FIRST));
        let secret = openssl(
            &["base64", "-d", "-A"].map(OsStr::new),
            base64.unwrap_or_default().as_bytes(),
        );
        let opens = ["pkeyutl", "-decrypt"].map(OsStr::new);
        let with = [OsStr::new("-inkey"), ours.as_os_str()];
        let first = openssl(
            &[&opens[..], &with, &PADDING.map(OsStr::new)].concat(),
            &secret,
        );
        let first: u64 = String::from_utf8(first)
            .ok()
            .and_then(|first| first.parse().ok())
            .expect("the first number");
        let words = ["seed", "total=", "gives up", "MISMATCH", "panicked"];
        // Any number that it may have come to would say as much.
        let numbers = (0..PLANTED_BUDGET).flat_map(|nth| {
            let number = first.wrapping_add(nth);
            [
                number.to_string(),
                format!("{number:x}"),
                format!("{number:X}"),
            ]
        });
        let tells = (words.into_iter().map(str::to_owned))
            .chain(numbers)
            .find(|word| stderr.contains(word) || stdout.contains(word));
        if out.status.success() || !is_one || tells.is_some() {
            eprintln!(
                "FAIL: {PLANTED_STOP} should end in two lines (status={:?}, beside it: {tells:?}):\n{stdout}\n{stderr}",
                out.status
            );
            return ExitCode::FAILURE;
        }
        eprintln!("OK: caught {PLANTED_STOP}, and the log doesn't say how");
        eprintln!(
            "all {} planted mistakes caught within {PLANTED_BUDGET} seeds",
            PLANTED_MISTAKES.len()
        );
        return ExitCode::SUCCESS;
    }

    // Before all else, so the line is there whatever happens. Nothing runs without it.
    if let Some(key) = &key {
        match first_number(key.as_ref()) {
            Ok((first, line)) => {
                println!("{line}");
                start_seed = first;
            }
            Err(why) => {
                eprintln!("the first number can't be encrypted, so nothing runs: {why}");
                return ExitCode::FAILURE;
            }
        }
    }
    let kernel =
        carrick_bare::build_kernel_as(carrick_bare::GUEST_PROFILE, "carrick-ladder", "kernel-test");
    let mut runner = match PlayRunner::new(kernel) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("init error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let arch = runner.arch();
    let started = Instant::now();
    let deadline = seconds.map(|s| started + Duration::from_secs(s));

    let mut total = 0u64;
    let mut checked = 0u64;
    let mut both_hung = 0u64;
    let mut discarded_seeds: Vec<String> = Vec::new();
    let mut runner_errors = 0usize;
    let mut rules = RuleCounts::default();
    let mut total_diffs = 0usize;
    let mut distinct = BTreeSet::new();

    let mut log = Log::new(reader, key.map(Into::into));
    let mut seed = start_seed;
    loop {
        if let Some(end) = deadline {
            if Instant::now() >= end {
                break;
            }
        } else if total >= count {
            break;
        }
        total += 1;

        let seq = generate_pipes(seed, arch);
        match runner.run_native_checked(&seq) {
            NativeResult::NonDeterministic => {
                discarded_seeds.push(log.name(seed));
            }
            NativeResult::Error(e) => {
                runner_errors += 1;
                eprintln!("ERROR seed={}: native runner failed: {e}", log.name(seed));
                break;
            }
            NativeResult::Ok(linux) => {
                checked += 1;
                let (arm_steps, arm_bytes) =
                    carrick_ladder::random::count_arm64_omitted_half_bytes(&linux.stdout);
                rules.arm64_partial_write_before_hole_steps += arm_steps;
                rules.arm64_partial_write_before_hole_bytes += arm_bytes;
                let carrick = runner.run_carrick(&seq);
                if linux.status == OutcomeStatus::DidNotEnd
                    && matches!(&carrick, Ok(c) if c.status == OutcomeStatus::DidNotEnd)
                {
                    both_hung += 1;
                }
                let allow_pre7_stop = !strict && host_linux_is_before_7();
                if let CompareResult::Diff(kind) =
                    compare_outcomes_for_linux(&seq, &linux, &carrick, &mut rules, allow_pre7_stop)
                {
                    total_diffs += 1;
                    let whole = Mismatch::whole(seed, &seq, kind, linux.clone(), carrick.clone());
                    let mismatch = if whole.is_a_stop() && reader == Reader::Anybody {
                        whole
                    } else {
                        shrink(&mut runner, seed, &seq, kind, linux, carrick)
                            .unwrap_or_else(|stop| *stop)
                    };
                    if mismatch.is_a_stop() && reader == Reader::Anybody {
                        // Nothing after this line either: how many sequences there were would say which one it was.
                        let run = env::var("GITHUB_RUN_NUMBER").ok();
                        print!("{}", log.finds(&mismatch, run.as_deref()));
                        return ExitCode::FAILURE;
                    }
                    let key = (mismatch.diff_kind, mismatch.minimized.format_human());
                    if distinct.insert(key) {
                        print!("{}", log.finds(&mismatch, None));
                        if distinct.len() >= max_diffs {
                            break;
                        }
                    }
                }
            }
        }
        seed = seed.wrapping_add(1);
    }

    print!("{}", log.ends());
    let linux_nondet = discarded_seeds.len() as u64;
    let discarded_seeds = discarded_seeds.join(", ");
    let stopped_early = rules.total_stopped_early();
    eprintln!(
        "done in {:.2?}: total={total} checked={checked} (both_hung={both_hung}) diffs={total_diffs} (distinct={}) discarded={linux_nondet} (linux_nondet={linux_nondet}, seeds=[{discarded_seeds}]) {rules}",
        started.elapsed(),
        distinct.len()
    );
    let too_many_discarded = carrick_ladder::random::exceeds_discard_limit(linux_nondet, total);
    if too_many_discarded {
        eprintln!(
            "ERROR: discarded {linux_nondet}/{total} (> 1%, seeds=[{discarded_seeds}]) — generator defect"
        );
    }
    let too_many_stopped =
        carrick_ladder::random::exceeds_stopped_early_limit(stopped_early, total);
    if too_many_stopped {
        eprintln!("ERROR: not compared to end {stopped_early}/{total} (> 1%)");
    }
    let seeds = log.seeds();
    match &seeds {
        Ok(Some(line)) => println!("{line}"),
        Ok(None) => (),
        Err(why) => eprintln!("the seeds can't be encrypted, so nobody reads them: {why}"),
    }
    if total_diffs > 0
        || too_many_discarded
        || too_many_stopped
        || runner_errors > 0
        || seeds.is_err()
    {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("random-calls runs only on Linux");
    std::process::ExitCode::FAILURE
}
