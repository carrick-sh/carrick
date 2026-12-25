use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "sleepers",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        may_never_end: Some(
            "process 1 reads what two writers write, and holds the writing end itself",
        ),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("sleepers"))
    }],
);
