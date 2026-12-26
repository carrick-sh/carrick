use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "writes_nonblock",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it stops with 1 if a child or a call fails",
        ),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("writes_nonblock"))
    }],
);
