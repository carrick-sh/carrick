use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "waits",
    &[Facts {
        lacks: Some(Missing {
            place: Lacks::Everywhere,
            why: "it asks `wait4` and `waitid` for the CPU time that a child has used, which comes in slice 5",
        }),
        ..Facts::of(Case::plain("waits"))
    }],
);
