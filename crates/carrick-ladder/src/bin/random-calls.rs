//! Runs random sequences of system calls on real Linux and carrick, shrinking any differences (#5193).
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use carrick_ladder::random::{
        NativeResult, OutcomeStatus, PlayRunner, RuleCounts, classify_diff, format_diff,
        generate_pipes, shrink,
    };
    use std::{
        collections::BTreeSet,
        env,
        process::ExitCode,
        time::{Duration, Instant},
    };

    let mut start_seed: u64 = 1;
    let mut count: u64 = 1000;
    let mut max_diffs: usize = 20;
    let mut seconds: Option<u64> = None;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--prove-planted" => {
                use carrick_ladder::random::{PLANTED_BUDGET, PLANTED_MISTAKES};
                let exe = env::current_exe().expect("current exe");
                let parse_diffs = |stderr: &str| -> Option<usize> {
                    stderr.lines().rev().find_map(|line| {
                        let rest = line.split("diffs=").nth(1)?;
                        let num = rest.split_whitespace().next()?;
                        num.parse::<usize>().ok()
                    })
                };
                // 1. Healthy run first: must exit 0 and report diffs=0.
                let healthy = std::process::Command::new(&exe)
                    .env_remove("CARRICK_PLANTED")
                    .args([
                        "--seed",
                        "1",
                        "--count",
                        &PLANTED_BUDGET.to_string(),
                        "--max-diffs",
                        "1",
                    ])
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
                        .args([
                            "--seed",
                            "1",
                            "--count",
                            &PLANTED_BUDGET.to_string(),
                            "--max-diffs",
                            "1",
                        ])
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
                eprintln!(
                    "all {} planted mistakes caught within {PLANTED_BUDGET} seeds",
                    PLANTED_MISTAKES.len()
                );
                return ExitCode::SUCCESS;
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
            other => {
                eprintln!("unknown argument: {other}");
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
    let mut discarded_seeds: Vec<u64> = Vec::new();
    let mut runner_errors = 0usize;
    let mut rules = RuleCounts::default();
    let mut total_diffs = 0usize;
    let mut distinct = BTreeSet::new();

    let mut seed = start_seed;
    loop {
        if let Some(end) = deadline {
            if Instant::now() >= end {
                break;
            }
        } else if seed >= start_seed.saturating_add(count) {
            break;
        }
        total += 1;

        let seq = generate_pipes(seed, arch);
        match runner.run_native_checked(&seq) {
            NativeResult::NonDeterministic => {
                discarded_seeds.push(seed);
            }
            NativeResult::Error(e) => {
                runner_errors += 1;
                eprintln!("ERROR seed={seed}: native runner failed: {e}");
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
                if let Some(kind) = classify_diff(&seq, &linux, &carrick, &mut rules) {
                    total_diffs += 1;
                    let mismatch = shrink(&mut runner, seed, &seq, kind, linux, carrick);
                    let key = (mismatch.diff_kind, mismatch.minimized.format_human());
                    if distinct.insert(key) {
                        println!("{}", format_diff(&mismatch));
                        if distinct.len() >= max_diffs {
                            break;
                        }
                    }
                }
            }
        }
        seed = seed.wrapping_add(1);
    }

    let linux_nondet = discarded_seeds.len() as u64;
    let stopped_early = rules.total_stopped_early();
    eprintln!(
        "done in {:.2?}: total={total} checked={checked} (both_hung={both_hung}) diffs={total_diffs} (distinct={}) discarded={linux_nondet} (linux_nondet={linux_nondet}, seeds={discarded_seeds:?}) {rules}",
        started.elapsed(),
        distinct.len()
    );
    let too_many_discarded = carrick_ladder::random::exceeds_discard_limit(linux_nondet, total);
    if too_many_discarded {
        eprintln!(
            "ERROR: discarded {linux_nondet}/{total} (> 1%, seeds={discarded_seeds:?}) — generator defect"
        );
    }
    let too_many_stopped =
        carrick_ladder::random::exceeds_stopped_early_limit(stopped_early, total);
    if too_many_stopped {
        eprintln!("ERROR: not compared to end {stopped_early}/{total} (> 1%)");
    }
    if total_diffs > 0 || too_many_discarded || too_many_stopped || runner_errors > 0 {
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
