use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sched_getaffinity",
    &[Facts::of(Case::plain("sched_getaffinity"))],
);
