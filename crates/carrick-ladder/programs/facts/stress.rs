use crate::facts::*;

/// The case is short. `tests/stress.rs` plays many rounds.
pub const PROGRAM: Program = Program::manual(
    "stress",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "whoever is refused memory says so and ends with 1. But if a process is killed as it runs a new program, it may have been refused that",
        ),
        ..Facts::of(Case {
            args: &["1", "20", "8"],
            brings: &["stress"],
            ..Case::plain("stress")
        })
    }],
);
