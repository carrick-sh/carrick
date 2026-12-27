use crate::facts::*;

pub const PROGRAM: Program = Program::ours_with_a_library(
    "std-slice4",
    "trees",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[FUTEX, GETTID],
        ..Facts::of(Case {
            args: &["4 8 20"],
            ..Case::plain("trees")
        })
    }],
);
