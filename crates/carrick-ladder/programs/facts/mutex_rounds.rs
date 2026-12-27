use crate::facts::*;

pub const PROGRAM: Program = Program::ours_with_a_library(
    "std-slice4",
    "mutex_rounds",
    // `a_million_rounds_with_a_mutex` in `tests/often.rs` asks for a million.
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[FUTEX],
        ..Facts::of(Case {
            args: &["20"],
            ..Case::plain("mutex_rounds")
        })
    }],
);
