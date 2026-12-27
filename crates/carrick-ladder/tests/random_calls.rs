//! Tests for random syscall sequences and typed known-difference rules (#5193).
use carrick_ladder::{
    programs::TargetArch,
    random::{
        DiffKind, MismatchKind, OP_FSTAT, OP_PIPE2, OP_POLL, OP_WRITE, OutcomeStatus, PTR_HALF,
        PTR_NOWHERE, PTR_VALID, RAW_SLOT, RuleCounts, RunOutcome, Sequence, Step, classify_diff,
        count_arm64_omitted_half_bytes, encode_batch, generate_pipes,
    },
};

fn step(op: u8, flags: u8) -> Step {
    Step {
        op,
        flags,
        slot_a: RAW_SLOT,
        slot_b: RAW_SLOT,
        slot_out: RAW_SLOT,
        slot_out2: RAW_SLOT,
        aux: 0,
        arg0: 0,
        arg1: 0,
        arg2: 0,
        arg3: 0,
    }
}

/// No mistake: verifies determinism of the SplitMix64 generator and CBAT encoder in random.rs.
#[test]
fn same_seed_gives_same_sequence_and_batch() {
    for arch in TargetArch::ALL {
        let a = generate_pipes(42, arch);
        let b = generate_pipes(42, arch);
        assert_eq!(a, b);
        assert_eq!(a.encode(), b.encode());
        assert_eq!(encode_batch(1, 5, arch), encode_batch(1, 5, arch));
    }
    let half_seq = Sequence {
        steps: vec![step(OP_PIPE2, PTR_HALF), step(OP_FSTAT, PTR_HALF)],
    };
    assert_eq!(
        count_arm64_omitted_half_bytes(&half_seq, TargetArch::X86_64),
        (0, 0)
    );
    assert_eq!(
        count_arm64_omitted_half_bytes(&half_seq, TargetArch::Aarch64),
        (2, 4 + 127)
    );
}

#[test]
fn known_rule_poll_after_failed_write_counts_and_is_strict() {
    let seq = Sequence {
        steps: vec![
            step(OP_PIPE2, PTR_VALID),
            step(OP_WRITE, PTR_NOWHERE),
            step(OP_POLL, PTR_VALID),
        ],
    };
    let linux = RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "0: 0 buf=0000000001000000\n1: -14\n2: 1 buf=00000000012001000100000001200000\n"
            .to_owned(),
    };
    let carrick = Ok(RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "0: 0 buf=0000000001000000\n1: -14\n2: 0 buf=00000000012000000100000001200000\n"
            .to_owned(),
    });
    let mut rules = RuleCounts::default();
    assert_eq!(classify_diff(&seq, &linux, &carrick, &mut rules), None);
    assert_eq!(rules.poll_after_failed_pipe_write, 1);

    // If a different bit (e.g. POLLOUT 0x0004) differs, the rule must NOT excuse it.
    let linux_pollout = RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "0: 0 buf=0000000001000000\n1: -14\n2: 1 buf=00000000050004000100000001200000\n"
            .to_owned(),
    };
    let carrick_pollout = Ok(RunOutcome {
        status: OutcomeStatus::Exited(0),
        stdout: "0: 0 buf=0000000001000000\n1: -14\n2: 0 buf=00000000050000000100000001200000\n"
            .to_owned(),
    });
    let mut rules2 = RuleCounts::default();
    assert_eq!(
        classify_diff(&seq, &linux_pollout, &carrick_pollout, &mut rules2),
        Some(DiffKind {
            op: Some(OP_POLL),
            kind: MismatchKind::ReturnVal,
        }),
        "known rule must not excuse other poll bits"
    );
    assert_eq!(rules2.poll_after_failed_pipe_write, 0);
}
