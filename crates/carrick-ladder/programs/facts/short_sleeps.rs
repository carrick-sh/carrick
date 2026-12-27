use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "short_sleeps",
    // `a_million_sleeps_and_none_ends_early` in `tests/often.rs` asks for a million.
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        ..Facts::of(Case {
            args: &["40"],
            ..Case::plain("short_sleeps")
        })
    }],
);
