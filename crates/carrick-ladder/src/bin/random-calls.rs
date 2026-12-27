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
                    if out.status.success() {
                        eprintln!(
                            "FAIL: {mistake} was NOT caught within {PLANTED_BUDGET} seeds!\n{}",
                            String::from_utf8_lossy(&out.stderr)
                        );
                        return ExitCode::FAILURE;
                    }
                    eprintln!("OK: caught {mistake}");
                }
                eprintln!(
                    "all {} planted mistakes caught within {PLANTED_BUDGET} seeds",
                    PLANTED_MISTAKES.len()
                );
                return ExitCode::SUCCESS;
            }
            "--build-play" => {
                use carrick_ladder::programs::{self, ProgramKind, Spec, TargetArch};
                let spec = Spec {
                    name: "play",
                    kind: ProgramKind::Linux,
                };
                let dir =
                    std::env::temp_dir().join(format!("carrick-build-play-{}", std::process::id()));
                let _ = std::fs::create_dir_all(&dir);
                for arch in TargetArch::ALL {
                    let bytes = programs::build(&spec, arch, &dir).expect("build play");
                    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("programs")
                        .join(format!("play.{}", arch.name()));
                    std::fs::write(&out, &bytes).expect("write play binary");
                    eprintln!("wrote {} ({} bytes)", out.display(), bytes.len());
                }
                let _ = std::fs::remove_dir_all(&dir);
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
    let mut linux_nondet = 0u64;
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
                linux_nondet += 1;
            }
            NativeResult::Ok(linux) => {
                checked += 1;
                let (arm_steps, arm_bytes) =
                    carrick_ladder::random::count_arm64_omitted_half_bytes(&seq, arch);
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

    eprintln!(
        "done in {:.2?}: total={total} checked={checked} (both_hung={both_hung}) diffs={total_diffs} (distinct={}) discarded={linux_nondet} (linux_nondet={linux_nondet}) known_rules=({rules})",
        started.elapsed(),
        distinct.len()
    );
    let too_many_discarded = total > 0 && linux_nondet * 100 > total;
    if too_many_discarded {
        eprintln!("ERROR: discarded {linux_nondet}/{total} (> 1%) — generator defect");
    }
    if total_diffs > 0 || too_many_discarded {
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
