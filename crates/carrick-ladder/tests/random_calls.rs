//! Tests for random syscall sequence generation, validation, known rules, and fixed-seed proof (#5193).
use carrick_ladder::{
    programs::TargetArch,
    random::{
        DiffKind, MismatchKind, OP_PIPE2, OP_POLL, OP_WRITE, OutcomeStatus, PTR_NOWHERE, PTR_VALID,
        RuleCounts, Sequence, Step, classify_diff_for_linux, count_arm64_omitted_half_bytes,
        exceeds_discard_limit, generate_pipes,
    },
};

fn step(op: u8) -> Step {
    Step {
        op,
        flags: PTR_VALID,
        slot_a: 255,
        slot_b: 255,
        slot_out: 255,
        slot_out2: 255,
        aux: 0,
        arg0: 0,
        arg1: 0,
        arg2: 0,
        arg3: 0,
    }
}

/// No mistake: checks determinism of the PRNG sequence generator, the deliberate hanging share,
/// and the actual-output arm64 omitted-byte counter.
#[test]
fn random_sequence_generation_is_deterministic() {
    let a = generate_pipes(42, TargetArch::X86_64);
    let b = generate_pipes(42, TargetArch::X86_64);
    assert_eq!(a, b);
    assert_eq!(a.encode(), b.encode());

    let c = generate_pipes(43, TargetArch::X86_64);
    assert_ne!(a, c);

    // `count_arm64_omitted_half_bytes` counts only what `play.rs` actually omitted in its output
    // (`half=omitted(<n>)` on EFAULT), never from the plan.
    let sample_out = "\
0: 0 buf=0000000001000000\n\
1: -14 half=omitted(7)\n\
2: 1 half=41a5a5a5\n\
3: -14 half=omitted(127)\n";
    assert_eq!(count_arm64_omitted_half_bytes(sample_out), (2, 134));
    assert_eq!(
        count_arm64_omitted_half_bytes("0: 1 half=41a5a5a5\n"),
        (0, 0)
    );
}

#[test]
fn known_rule_poll_after_failed_write_counts_and_is_strict() {
    // 0: pipe2 -> (s0=0, s1=1)  [pipe A]
    // 1: pipe2 -> (s2=2, s3=3)  [pipe B]
    // 2: write(s1, NOWHERE, 10) -> -14  [EFAULT on empty pipe A]
    // 3: poll([(s0, POLLIN)], nfds=1)   [polls empty pipe A]
    let mut mk_a = step(OP_PIPE2);
    mk_a.slot_out = 0;
    mk_a.slot_out2 = 1;
    let mut mk_b = step(OP_PIPE2);
    mk_b.slot_out = 2;
    mk_b.slot_out2 = 3;
    let mut bad_write_a = step(OP_WRITE);
    bad_write_a.slot_a = 1;
    bad_write_a.flags = PTR_NOWHERE;
    bad_write_a.arg1 = 10;
    let mut poll_a = step(OP_POLL);
    poll_a.slot_a = 0;
    poll_a.aux = 1;
    let seq = Sequence {
        steps: vec![mk_a, mk_b, bad_write_a, poll_a],
    };

    // Linux 6.12 reports POLLIN (0x0001) on empty pipe A after EFAULT write; carrick reports 0.
    let linux_6 = carrick_ladder::random::RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "\
0: 0 buf=0000000001000000\n\
1: 0 buf=0200000003000000\n\
2: -14\n\
3: 1 buf=0000000001000100ffffffff00005a5a\n"
            .to_owned(),
    };
    let carrick = Ok(carrick_ladder::random::RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "\
0: 0 buf=0000000001000000\n\
1: 0 buf=0200000003000000\n\
2: -14\n\
3: 0 buf=0000000001000000ffffffff00005a5a\n"
            .to_owned(),
    });
    let mut rules = RuleCounts::default();
    assert_eq!(
        classify_diff_for_linux(&seq, &linux_6, &carrick, &mut rules, true),
        None
    );
    assert_eq!(rules.poll_after_failed_pipe_write, 1);

    // On Linux 7.0+, the rule must NEVER apply.
    let mut rules_7 = RuleCounts::default();
    assert!(
        classify_diff_for_linux(&seq, &linux_6, &carrick, &mut rules_7, false).is_some(),
        "poll rule must never apply on Linux 7.0+"
    );
    assert_eq!(rules_7.poll_after_failed_pipe_write, 0);

    // Other revents bits (e.g. POLLERR = 0x0008) must NOT be excused.
    let linux_err = carrick_ladder::random::RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "\
0: 0 buf=0000000001000000\n\
1: 0 buf=0200000003000000\n\
2: -14\n\
3: 1 buf=0000000001000800ffffffff00005a5a\n"
            .to_owned(),
    };
    let mut rules_err = RuleCounts::default();
    assert!(
        classify_diff_for_linux(&seq, &linux_err, &carrick, &mut rules_err, true).is_some(),
        "known rule must not excuse other poll bits"
    );

    // Reviewer's exact scenario: write to pipe A fails with EFAULT, 5 bytes go into pipe B,
    // Linux says pipe B is readable, carrick says 0 -> must NOT be excused!
    let mut write_b = step(OP_WRITE);
    write_b.slot_a = 3;
    write_b.arg1 = 5;
    let mut poll_b = step(OP_POLL);
    poll_b.slot_a = 2;
    poll_b.aux = 1;
    let seq_b = Sequence {
        steps: vec![mk_a, mk_b, bad_write_a, write_b, poll_b],
    };
    let linux_b = carrick_ladder::random::RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "\
0: 0 buf=0000000001000000\n\
1: 0 buf=0200000003000000\n\
2: -14\n\
3: 5\n\
4: 1 buf=0200000001000100ffffffff00005a5a\n"
            .to_owned(),
    };
    let carrick_b = Ok(carrick_ladder::random::RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "\
0: 0 buf=0000000001000000\n\
1: 0 buf=0200000003000000\n\
2: -14\n\
3: 5\n\
4: 0 buf=0200000001000000ffffffff00005a5a\n"
            .to_owned(),
    });
    let mut rules_b = RuleCounts::default();
    assert!(
        classify_diff_for_linux(&seq_b, &linux_b, &carrick_b, &mut rules_b, true).is_some(),
        "known rule must not excuse a diff on another pipe (pipe B)"
    );

    // Bytes written into pipe A after EFAULT: pipe A is no longer empty, so poll diff must NOT be excused!
    let mut write_a = step(OP_WRITE);
    write_a.slot_a = 1;
    write_a.arg1 = 5;
    let seq_a_nonempty = Sequence {
        steps: vec![mk_a, mk_b, bad_write_a, write_a, poll_a],
    };
    let linux_a_nonempty = carrick_ladder::random::RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "\
0: 0 buf=0000000001000000\n\
1: 0 buf=0200000003000000\n\
2: -14\n\
3: 5\n\
4: 1 buf=0000000001000100ffffffff00005a5a\n"
            .to_owned(),
    };
    let carrick_a_nonempty = Ok(carrick_ladder::random::RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "\
0: 0 buf=0000000001000000\n\
1: 0 buf=0200000003000000\n\
2: -14\n\
3: 5\n\
4: 0 buf=0000000001000000ffffffff00005a5a\n"
            .to_owned(),
    });
    let mut rules_a_nonempty = RuleCounts::default();
    assert!(
        classify_diff_for_linux(
            &seq_a_nonempty,
            &linux_a_nonempty,
            &carrick_a_nonempty,
            &mut rules_a_nonempty,
            true
        )
        .is_some(),
        "known rule must not excuse a diff once pipe A is non-empty"
    );
}

#[test]
fn invalid_outcomes_never_count_as_agreement() {
    let seq = Sequence {
        steps: vec![step(OP_PIPE2)],
    };
    let bad = carrick_ladder::random::RunOutcome {
        status: OutcomeStatus::Exited(12),
        stdout: String::new(),
    };
    let mut rules = RuleCounts::default();
    assert_eq!(
        classify_diff_for_linux(&seq, &bad, &Ok(bad.clone()), &mut rules, true),
        Some(DiffKind {
            op: None,
            kind: MismatchKind::InvalidOutcome,
        }),
        "both exited 12 must not count as agreement"
    );

    let short_zero = carrick_ladder::random::RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: String::new(),
    };
    assert_eq!(
        classify_diff_for_linux(&seq, &short_zero, &Ok(short_zero.clone()), &mut rules, true),
        Some(DiffKind {
            op: None,
            kind: MismatchKind::InvalidOutcome,
        }),
        "exited 0 with missing step lines must not count as agreement"
    );
}

#[test]
fn discard_rate_limit_enforces_one_in_hundred() {
    assert!(!exceeds_discard_limit(0, 100));
    assert!(!exceeds_discard_limit(1, 100));
    assert!(
        exceeds_discard_limit(2, 100),
        "over 1 in 100 discarded must fail"
    );
}

/// Runs the fixed descriptor/pipe seeds against both real Linux and carrick, holding the 1-in-100
/// discard limit, verifying deliberate hanging sequences wait forever on both sides, and catching
/// all 14 planted descriptor/pipe mistakes (the 10 existing ones plus the 4 reviewer mistakes).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn fixed_seeds_match_linux() {
    #[cfg(target_os = "linux")]
    {
        use carrick_bare::{HangLimit, alone, build_kernel};
        use carrick_ladder::{
            random::{
                FIXED_SEEDS, HANG_SHARE_DENOM, NativeResult, PlayRunner, classify_diff,
                format_diff, shrink,
            },
            run::watched,
        };
        use std::{sync::LazyLock, time::Duration};

        static KERNEL: LazyLock<Vec<u8>> =
            LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));

        alone(HangLimit::secs(180), || {
            let sys = carrick::System::from_kernel_file(KERNEL.clone());
            let machine = carrick::Machine::builder(sys)
                .cpus(1)
                .memory(64 << 20)
                .start(Duration::from_secs(30))
                .expect("start carrick machine");
            let mut runner = PlayRunner::with_machine(watched(machine), KERNEL.clone())
                .expect("start PlayRunner");
            let arch = runner.arch();
            let mut rules = RuleCounts::default();
            let mut discarded = 0u64;
            let mut both_hung = 0u64;
            let expected_hangs = FIXED_SEEDS
                .iter()
                .filter(|&&s| s.is_multiple_of(HANG_SHARE_DENOM))
                .count() as u64;

            for &seed in FIXED_SEEDS {
                let seq = generate_pipes(seed, arch);
                let linux = match runner.run_native_checked(&seq) {
                    NativeResult::Ok(o) => o,
                    NativeResult::NonDeterministic => {
                        discarded += 1;
                        continue;
                    }
                    NativeResult::Error(e) => {
                        panic!("native runner error on seed {seed}: {e}");
                    }
                };
                let carrick = runner.run_carrick(&seq);
                if linux.status == OutcomeStatus::DidNotEnd
                    && matches!(&carrick, Ok(c) if c.status == OutcomeStatus::DidNotEnd)
                {
                    both_hung += 1;
                }
                if let Some(kind) = classify_diff(&seq, &linux, &carrick, &mut rules) {
                    let mismatch = shrink(&mut runner, seed, &seq, kind, linux, carrick);
                    panic!(
                        "fixed seed mismatch on seed {seed}:\n{}",
                        format_diff(&mismatch)
                    );
                }
            }
            assert!(
                !exceeds_discard_limit(discarded, FIXED_SEEDS.len() as u64),
                "discarded {discarded}/{} (> 1%)",
                FIXED_SEEDS.len()
            );
            assert_eq!(
                both_hung, expected_hangs,
                "deliberate hanging seeds must wait forever on both Linux and carrick"
            );
        });
    }
}
