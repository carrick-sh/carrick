use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "procladder_mixed",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without a child or a thread it panics, and else it says what it has counted",
        ),
        may_never_end: Some(
            "it waits until each child has said that it's there, and those that live keep the pipe open for one that never does",
        ),
        may_miss: &[FUTEX, GETTID],
        ..Facts::of(Case::plain("procladder_mixed"))
    }],
);
