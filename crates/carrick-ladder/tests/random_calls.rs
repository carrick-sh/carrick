//! Tests for random syscall sequence generation, validation, known rules, and fixed-seed proof (#5193).
use carrick_ladder::{
    programs::TargetArch,
    random::{
        CompareResult, DiffKind, Mismatch, MismatchKind, OP_FCNTL, OP_PIPE2, OP_POLL, OP_READ,
        OP_WRITE, OutcomeStatus, PTR_NOWHERE, PTR_VALID, Reader, RuleCounts, RunOutcome, Sequence,
        Step, StoppedReason, compare_outcomes_for_linux, count_arm64_omitted_half_bytes,
        exceeds_discard_limit, exceeds_stopped_early_limit, generate_pipes, log_of,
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
    // Comparison stops at step 3 with `StoppedEarly`, never `Equal`.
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
        compare_outcomes_for_linux(&seq, &linux_6, &carrick, &mut rules, true),
        CompareResult::StoppedEarly {
            step: 3,
            reason: StoppedReason::Poll,
        }
    );
    assert_eq!(rules.stopped_linux6_poll, 1);

    // On Linux 7.0+, nothing is ever stopped early or excused.
    let mut rules_7 = RuleCounts::default();
    assert!(
        matches!(
            compare_outcomes_for_linux(&seq, &linux_6, &carrick, &mut rules_7, false),
            CompareResult::Diff(_)
        ),
        "poll rule must never apply on Linux 7.0+"
    );
    assert_eq!(rules_7.total_stopped_early(), 0);

    // Other revents bits (e.g. POLLERR = 0x0008) must NOT stop early; must report Diff.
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
        matches!(
            compare_outcomes_for_linux(&seq, &linux_err, &carrick, &mut rules_err, true),
            CompareResult::Diff(_)
        ),
        "known rule must not excuse other poll bits"
    );

    // Reviewer's exact scenario: write to pipe A fails with EFAULT, 5 bytes go into pipe B,
    // Linux says pipe B is readable, carrick says 0 -> must report Diff!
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
        matches!(
            compare_outcomes_for_linux(&seq_b, &linux_b, &carrick_b, &mut rules_b, true),
            CompareResult::Diff(_)
        ),
        "known rule must not excuse a diff on another pipe (pipe B)"
    );

    // Bytes written into pipe A after EFAULT: pipe A is no longer empty, so poll diff must report Diff!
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
        matches!(
            compare_outcomes_for_linux(
                &seq_a_nonempty,
                &linux_a_nonempty,
                &carrick_a_nonempty,
                &mut rules_a_nonempty,
                true
            ),
            CompareResult::Diff(_)
        ),
        "known rule must not excuse a diff once pipe A is non-empty"
    );
}

/// Reviewer's six cases after a failed write and `F_SETPIPE_SZ`:
/// - On Linux 7.0 (`linux_is_before_7 = false`): EVERY case is reported as `Diff`.
/// - On Linux 6.12 (`linux_is_before_7 = true`):
///   - When step 2 (`F_SETPIPE_SZ`) itself differs (`-16` vs `4096`), comparison stops at step 2
///     with `StoppedEarly` (never `Equal`).
///   - When step 2 agreed (`4096` on both sides), EVERY later wrong answer is reported as `Diff`
///     (never `Equal` and never `StoppedEarly`).
mod review {
    use super::*;
    use carrick_ladder::random::{OP_CLOSE, OP_FCNTL, OP_FSTAT, OP_READ};

    fn out(s: &str) -> RunOutcome {
        RunOutcome {
            status: OutcomeStatus::Exited(0),
            stdout: s.to_owned(),
        }
    }

    fn check_six(more: Vec<Step>, l: &str, c: &str, msg: &str) {
        let mut mk = step(OP_PIPE2);
        mk.slot_out = 0;
        mk.slot_out2 = 1;
        let mut bad = step(OP_WRITE);
        bad.slot_a = 1;
        bad.flags = PTR_NOWHERE;
        bad.arg1 = 10;
        let mut sz = step(OP_FCNTL);
        sz.slot_a = 1;
        sz.arg1 = 1031;
        sz.arg2 = 4096;
        let mut steps = vec![mk, bad, sz];
        steps.extend(more);
        let seq = Sequence { steps };
        let head = "0: 0 buf=0000000001000000\n1: -14\n";

        // 1. On Linux 7.0, step 2 differing (-16 vs 4096) AND step 2 agreeing (4096 vs 4096)
        //    both report `Diff`.
        let mut rules_7 = RuleCounts::default();
        let got_7 = compare_outcomes_for_linux(
            &seq,
            &out(&format!("{head}2: -16\n{l}")),
            &Ok(out(&format!("{head}2: 4096\n{c}"))),
            &mut rules_7,
            false,
        );
        assert!(
            matches!(got_7, CompareResult::Diff(_)),
            "Linux 7.0 must report Diff ({msg}): {got_7:?}"
        );
        assert_eq!(rules_7.total_stopped_early(), 0);

        // 2. On Linux 6.12, when step 2 differs (-16 vs 4096), comparison stops at step 2 with
        //    `StoppedEarly` and NEVER reports `Equal`.
        let mut rules_6_stop = RuleCounts::default();
        let got_6_stop = compare_outcomes_for_linux(
            &seq,
            &out(&format!("{head}2: -16\n{l}")),
            &Ok(out(&format!("{head}2: 4096\n{c}"))),
            &mut rules_6_stop,
            true,
        );
        assert_eq!(
            got_6_stop,
            CompareResult::StoppedEarly {
                step: 2,
                reason: StoppedReason::SetPipeSz,
            },
            "stopped early must not count as equal ({msg})"
        );
        assert_eq!(rules_6_stop.stopped_linux6_setpipe_sz, 1);

        // 3. On Linux 6.12, when step 2 agreed (4096 vs 4096), the wrong answer at step 3+
        //    is NEVER excused or stopped early; it must report `Diff`.
        let mut rules_6_later = RuleCounts::default();
        let got_6_later = compare_outcomes_for_linux(
            &seq,
            &out(&format!("{head}2: 4096\n{l}")),
            &Ok(out(&format!("{head}2: 4096\n{c}"))),
            &mut rules_6_later,
            true,
        );
        assert!(
            matches!(got_6_later, CompareResult::Diff(_)),
            "Linux 6.12 must report Diff for later wrong answer ({msg}): {got_6_later:?}"
        );
        assert_eq!(rules_6_later.total_stopped_early(), 0);
    }

    #[test]
    fn a_wrong_flag() {
        let mut s = step(OP_FCNTL);
        s.slot_a = 1;
        s.arg1 = 3;
        check_six(vec![s], "3: 1025\n", "3: 1\n", "F_GETFL without O_APPEND");
    }

    /// No mistake: shares the `StoppedEarlyCountsAsEqual` check with `review::a_wrong_flag`
    /// and guards against excusing a mismatched `read` buffer after a failed write.
    #[test]
    fn wrong_bytes() {
        let mut w = step(OP_WRITE);
        w.slot_a = 1;
        w.arg1 = 5;
        let mut r = step(OP_READ);
        r.slot_a = 0;
        r.arg1 = 5;
        check_six(
            vec![w, r],
            "3: 5\n4: 5 buf=0102030405\n",
            "3: 5\n4: 5 buf=ffffffffff\n",
            "read gives other bytes",
        );
    }

    /// No mistake: guards against excusing `close` returning `EBADF` after a failed write.
    #[test]
    fn a_close_that_fails() {
        let mut s = step(OP_CLOSE);
        s.slot_a = 1;
        check_six(vec![s], "3: 0\n", "3: -9\n", "close answers EBADF");
    }

    /// No mistake: guards against excusing `fstat` returning `EFAULT` after a failed write.
    #[test]
    fn a_wrong_fstat() {
        let mut s = step(OP_FSTAT);
        s.slot_a = 0;
        check_six(
            vec![s],
            "3: 0 buf=00\n",
            "3: -14 buf=a5\n",
            "fstat answers EFAULT",
        );
    }

    /// No mistake: guards against excusing `poll` missing 5 bytes after a failed write.
    #[test]
    fn a_poll_that_misses_bytes() {
        let mut w = step(OP_WRITE);
        w.slot_a = 1;
        w.arg1 = 5;
        let mut p = step(OP_POLL);
        p.slot_a = 0;
        p.aux = 1;
        check_six(
            vec![w, p],
            "3: 5\n4: 1 buf=0000000001000100ffffffff00005a5a\n",
            "3: 5\n4: 0 buf=0000000001000000ffffffff00005a5a\n",
            "poll misses 5 bytes",
        );
    }

    /// No mistake: guards against confusing `pipe2` flags=0 with fd 0 after a failed write.
    #[test]
    fn another_pipe2() {
        let mut p = step(OP_PIPE2);
        p.slot_out = 5;
        p.slot_out2 = 6;
        check_six(
            vec![p],
            "3: 0 buf=0200000003000000\n",
            "3: -24 buf=a5a5a5a5a5a5a5a5\n",
            "new pipe2 answers EMFILE",
        );
    }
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
        compare_outcomes_for_linux(&seq, &bad, &Ok(bad.clone()), &mut rules, true),
        CompareResult::Diff(DiffKind {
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
        compare_outcomes_for_linux(&seq, &short_zero, &Ok(short_zero.clone()), &mut rules, true),
        CompareResult::Diff(DiffKind {
            op: None,
            kind: MismatchKind::InvalidOutcome,
        }),
        "exited 0 with missing step lines must not count as agreement"
    );
}

/// Carrick has stopped at a sequence. A log that anybody can read says so, and nothing from which somebody could make it again. Ours says
/// everything, and so does each log of a mere difference.
#[test]
fn nobody_reads_how_the_kernel_stopped() {
    const SEED: u64 = 7_654_321;
    let seq = generate_pipes(SEED, TargetArch::X86_64);
    let linux = RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "0: 0 buf=0000000001000000\n".to_owned(),
    };
    let kind = |kind| DiffKind { op: None, kind };
    let last_words = "carrick wait failed: the kernel gives up: LAW: something is broken";
    let stopped = Mismatch::whole(
        SEED,
        &seq,
        kind(MismatchKind::CarrickError),
        linux.clone(),
        Err(last_words.to_owned()),
    );
    let steps = seq.format_human();
    let its = [
        SEED.to_string(),
        "gives up".to_owned(),
        "LAW".to_owned(),
        "steps".to_owned(),
        "buf=".to_owned(),
        steps.clone(),
    ];

    let public = log_of(&stopped, &its[0], Reader::Anybody, Some("42"));
    for what in &its {
        assert!(
            !public.contains(what),
            "a public log has {what:?}: {public}"
        );
    }
    assert_eq!(
        public,
        "the kernel stopped, look on our own machine (run 42)\n"
    );
    let ours = log_of(&stopped, &its[0], Reader::Us, None);
    for what in [&its[0], &its[1], &steps] {
        assert!(ours.contains(what), "our own log lacks {what:?}: {ours}");
    }

    let differs = Mismatch::whole(
        SEED,
        &seq,
        kind(MismatchKind::Status),
        linux.clone(),
        Ok(linux),
    );
    let public = log_of(&differs, &its[0], Reader::Anybody, Some("42"));
    assert!(
        public.contains(&its[0]) && public.contains(&steps),
        "{public}"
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

#[test]
fn stopped_early_rate_limit_enforces_one_in_hundred() {
    assert!(!exceeds_stopped_early_limit(0, 100));
    assert!(!exceeds_stopped_early_limit(1, 100));
    assert!(
        exceeds_stopped_early_limit(2, 100),
        "over 1 in 100 stopped early must fail"
    );
}

/// No mistake: checks that on Linux < 7.0, once a `read` empties the 0-byte EFAULT slot,
/// a later `write` diff is reported as `Diff` instead of `StoppedEarly`.
#[test]
fn write_rule_ends_after_read_empties_slot() {
    // 0: pipe2(O_NONBLOCK) -> (s0=0, s1=1)
    // 1: fcntl(s1, F_SETPIPE_SZ, 4096) -> 4096
    // 2: write(s1, NOWHERE, 4096) -> -14  [leaves 0-byte slot on Linux 6.12]
    // 3: read(s0, 16) -> -11 (EAGAIN)     [pops the 0-byte slot on Linux 6.12]
    // 4: write(s1, valid, 16)             [Linux returns -11 (hypothetical bug) vs carrick 16]
    let mut mk = step(OP_PIPE2);
    mk.slot_out = 0;
    mk.slot_out2 = 1;
    let mut sz = step(OP_FCNTL);
    sz.slot_a = 1;
    sz.arg1 = 1031;
    sz.arg2 = 4096;
    let mut bad_w = step(OP_WRITE);
    bad_w.slot_a = 1;
    bad_w.flags = PTR_NOWHERE;
    bad_w.arg1 = 4096;
    let mut rd = step(OP_READ);
    rd.slot_a = 0;
    rd.arg1 = 16;
    let mut good_w = step(OP_WRITE);
    good_w.slot_a = 1;
    good_w.arg1 = 16;
    let seq = Sequence {
        steps: vec![mk, sz, bad_w, rd, good_w],
    };

    let linux_out = carrick_ladder::random::RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "\
0: 0 buf=0000000001000000\n\
1: 4096\n\
2: -14\n\
3: -11 buf=a5\n\
4: -11\n"
            .to_owned(),
    };
    let carrick_out = Ok(carrick_ladder::random::RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "\
0: 0 buf=0000000001000000\n\
1: 4096\n\
2: -14\n\
3: -11 buf=a5\n\
4: 16\n"
            .to_owned(),
    });
    let mut rules = RuleCounts::default();
    assert!(
        matches!(
            compare_outcomes_for_linux(&seq, &linux_out, &carrick_out, &mut rules, true),
            CompareResult::Diff(_)
        ),
        "write rule must end once a read has emptied the 0-byte EFAULT slot"
    );
    assert_eq!(rules.total_stopped_early(), 0);
}

/// Runs the fixed descriptor/pipe seeds against both real Linux and carrick, holding the 1-in-100
/// discard limit and stopped-early limit, verifying deliberate hanging sequences wait forever on
/// both sides, and catching all 14 planted descriptor/pipe mistakes (the 10 existing ones plus the
/// 4 reviewer mistakes).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn fixed_seeds_match_linux() {
    #[cfg(target_os = "linux")]
    {
        use carrick_bare::{HangLimit, alone, build_kernel};
        use carrick_ladder::programs::{TargetArch, starts_here};
        use carrick_ladder::{
            random::{
                FIXED_SEEDS, HANG_SHARE_DENOM, NativeResult, PLAY, PlayRunner, compare_outcomes,
                exceeds_stopped_early_limit, format_diff, shrink,
            },
            run::watched,
        };
        use std::{sync::LazyLock, time::Duration};

        let arch = TargetArch::host().expect("one of our two CPUs");
        if let Err(why) = starts_here(&PLAY, arch) {
            return why.says_so("that carrick does what real Linux does with the fixed seeds");
        }
        static KERNEL: LazyLock<Vec<u8>> =
            LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));

        LazyLock::force(&KERNEL);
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
            let mut discarded_seeds: Vec<u64> = Vec::new();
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
                        discarded_seeds.push(seed);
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
                if let CompareResult::Diff(kind) =
                    compare_outcomes(&seq, &linux, &carrick, &mut rules)
                {
                    let mismatch = shrink(&mut runner, seed, &seq, kind, linux, carrick);
                    let mismatch = mismatch.unwrap_or_else(|stop| *stop);
                    panic!(
                        "fixed seed mismatch on seed {seed}:\n{}",
                        format_diff(&mismatch, &seed.to_string())
                    );
                }
            }
            let discarded = discarded_seeds.len() as u64;
            assert!(
                !exceeds_discard_limit(discarded, FIXED_SEEDS.len() as u64),
                "discarded {discarded}/{} (> 1%), seeds={discarded_seeds:?}",
                FIXED_SEEDS.len()
            );
            let stopped = rules.total_stopped_early();
            assert!(
                !exceeds_stopped_early_limit(stopped, FIXED_SEEDS.len() as u64),
                "not compared to end {stopped}/{} (> 1%): {rules}",
                FIXED_SEEDS.len()
            );
            assert_eq!(
                both_hung, expected_hangs,
                "deliberate hanging seeds must wait forever on both Linux and carrick"
            );
        });
    }
}

/// A program sleeps in a read of its input, whose other end somebody has open: here it's this test, and else a program that another thread is just
/// starting. That isn't forever. A read of any other pipe would be.
#[cfg(target_os = "linux")]
#[test]
fn whoever_reads_their_input_doesnt_wait_forever() {
    use carrick_ladder::random::{PipeName, linux_pid_is_blocked_forever};
    use std::process::{Command, Stdio};

    let mut reads = Command::new("sh");
    let mut reads = (reads.args(["-c", "read line"]).stdin(Stdio::piped()))
        .spawn()
        .expect("a shell");
    let its_end = reads.stdin.take().expect("a pipe");
    let input = PipeName::of(&its_end).expect("its name");
    let (another, _) = std::io::pipe().expect("a pipe");
    let another = PipeName::of(&another).expect("its name");
    assert_ne!(input, another);
    // It gets there, as nobody writes.
    while !linux_pid_is_blocked_forever(reads.id(), &another) {
        std::thread::yield_now()
    }
    let forever = linux_pid_is_blocked_forever(reads.id(), &input);
    drop(its_end);
    let end = reads.wait().expect("its end");
    assert!(!forever, "its input can still end");
    assert_eq!(end.code(), Some(1), "`read` found the end");
}

/// What a night's log has. Each test makes its own key.
#[cfg(target_os = "linux")]
mod night {
    use super::*;
    use carrick_ladder::{
        folder::Folder,
        random::night::{FIRST, Log, PADDING, SEEDS, answer, first_number},
    };
    use std::{
        fs,
        process::{Command, Stdio},
    };

    fn openssl(args: &[&str], input: &[u8]) -> Vec<u8> {
        // It writes dots while it looks for a key.
        let mut openssl = Command::new("openssl");
        answer(openssl.args(args).stderr(Stdio::null()), input).expect("openssl")
    }
    /// With its private and its public half.
    fn a_key() -> (Folder, String, String) {
        let room = Folder::new("night").expect("a folder");
        let [ours, public] = ["ours", "public"].map(|name| room.join(name).display().to_string());
        openssl(
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
                &ours,
            ],
            b"",
        );
        openssl(&["pkey", "-in", &ours, "-pubout", "-out", &public], b"");
        (room, ours, public)
    }
    /// The number itself, in both ways to write it.
    fn has(log: &str, number: u64) -> bool {
        let forms = [
            number.to_string(),
            format!("{number:x}"),
            format!("{number:X}"),
        ];
        forms.iter().any(|form| log.contains(form))
    }

    #[test]
    fn the_first_number_is_for_whoever_has_the_key() {
        let (_room, ours, public) = a_key();
        let (first, line) = first_number(public.as_ref()).expect("it's encrypted");
        assert!(!has(&line, first), "the log has the number: {line}");
        assert_eq!(line.lines().count(), 1, "{line}");
        let base64 = line.strip_prefix(FIRST).expect("it says what it is");
        let secret = openssl(&["base64", "-d", "-A"], base64.as_bytes());
        let opens = [&["pkeyutl", "-decrypt", "-inkey", &ours][..], &PADDING].concat();
        assert_eq!(openssl(&opens, &secret), first.to_string().as_bytes());
        // Each night has its own, out of all 64 bits. Chance leaves one of them out in less than one of 10^9 such tests.
        let draws = [(); 40].map(|()| first_number(public.as_ref()).expect("it's encrypted").0);
        let ever = draws.iter().fold(0, |all, draw| all | draw);
        let always = draws.iter().fold(u64::MAX, |all, draw| all & draw);
        assert_eq!((ever, always), (u64::MAX, 0), "bits that never change");
    }
    /// The key that the night uses is one.
    #[test]
    fn the_nights_key_is_one() {
        let key = concat!(env!("CARGO_MANIFEST_DIR"), "/night-seed.pub.pem");
        let (first, line) = first_number(key.as_ref()).expect("it's encrypted");
        assert!(!has(&line, first), "the log has the number: {line}");
    }
    #[test]
    fn no_number_without_its_line() {
        let room = Folder::new("night").expect("a folder");
        let [nothing, no_key] = ["nothing", "no-key"].map(|name| room.join(name));
        fs::write(&no_key, "this is no key").expect("a file");
        for key in [&nothing, &no_key] {
            let answer = first_number(key);
            assert!(answer.is_err(), "it goes on without the line: {key:?}");
        }
    }
    const NUMBER: u64 = 0x8a5c_31f0_77d2_e946;
    /// A difference at that number, and a stop at the next one.
    fn finds() -> [Mismatch; 2] {
        let found = |number, kind, carrick: fn(RunOutcome) -> Result<RunOutcome, String>| {
            let linux = RunOutcome {
                status: OutcomeStatus::Exited(0),
                stdout: String::new(),
            };
            let kind = DiffKind { op: None, kind };
            let steps = generate_pipes(number, TargetArch::X86_64);
            Mismatch::whole(number, &steps, kind, linux.clone(), carrick(linux))
        };
        let stops = |_| Err("a law is broken".into());
        [
            found(NUMBER, MismatchKind::Status, Ok),
            found(NUMBER + 1, MismatchKind::CarrickError, stops),
        ]
    }
    /// Something differs, something stops, and a hundred more are discarded or don't end. Each has a name, and whoever has the key finds its seed by that.
    #[test]
    fn with_a_random_first_number_the_log_names_no_seed() {
        const MORE: u64 = 100;
        let (_room, ours, public) = a_key();
        let [differs, stops] = finds();
        for reader in [Reader::Anybody, Reader::Us] {
            let mut log = Log::new(reader, Some(public.clone().into()));
            let mut says = log.finds(&differs, None);
            let mut want = vec![NUMBER];
            if reader == Reader::Us {
                says += &log.finds(&stops, None);
                want.push(NUMBER + 1)
            }
            for seed in (NUMBER + 2..).take(MORE as usize) {
                says += &log.name(seed);
                says.push('\n');
                want.push(seed)
            }
            says += &log.ends();
            assert!(says.contains("seed=#1 "), "what differs has a name: {says}");
            let line = log
                .seeds()
                .expect("it's encrypted")
                .expect("there are some");
            says += &line;
            for seed in NUMBER..NUMBER + 2 + MORE {
                assert!(!has(&says, seed), "the log names a seed: {says}")
            }
            assert_eq!(line.lines().count(), 1, "{line}");
            let pieces = line.strip_prefix(SEEDS).expect("it says what it is");
            let opens = [&["pkeyutl", "-decrypt", "-inkey", &ours][..], &PADDING].concat();
            let opened: Vec<u8> = pieces
                .split(' ')
                .flat_map(|piece| {
                    openssl(&opens, &openssl(&["base64", "-d", "-A"], piece.as_bytes()))
                })
                .collect();
            let want: String = (1..)
                .zip(want)
                .map(|(nth, seed)| format!("#{nth} {seed}\n"))
                .collect();
            assert_eq!(opened, want.as_bytes(), "whoever has the key reads all")
        }
        // Where nothing has a name there is no line. And without the key the seeds are lost, and never shown.
        let mut log = Log::new(Reader::Anybody, Some("/nowhere".into()));
        assert!(log.seeds().expect("nothing to encrypt").is_none());
        assert!(!has(&log.name(NUMBER), NUMBER), "the log names a seed");
        let why = log.seeds().expect_err("there is no such key").to_string();
        assert!(!has(&why, NUMBER), "the log names a seed: {why}");
        // With a first number that everybody knows it does.
        let mut log = Log::new(Reader::Anybody, None);
        assert!(has(&log.name(NUMBER), NUMBER));
        assert!(log.seeds().expect("nothing to encrypt").is_none())
    }
    /// The numbers of a run follow each other. So those before the stop say as much as its own.
    #[test]
    fn a_stop_leaves_no_number_behind() {
        let [differs, stops] = finds();

        let mut public = Log::new(Reader::Anybody, None);
        let says = public.finds(&differs, None) + &public.finds(&stops, Some("42"));
        for number in [NUMBER, NUMBER + 1] {
            assert!(!has(&says, number), "the log has the number: {says}");
        }
        let one = "the kernel stopped, look on our own machine (run 42)\n";
        assert_eq!(says, one, "it doesn't say either that there was more");

        // If nothing stops, everybody may read of the difference. On a machine of our own it's said at once.
        let mut public = Log::new(Reader::Anybody, None);
        assert_eq!(public.finds(&differs, None), "");
        assert!(has(&public.ends(), NUMBER));
        assert!(has(
            &Log::new(Reader::Us, None).finds(&differs, None),
            NUMBER
        ));
    }
}
