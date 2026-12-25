use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "waits",
    &[Facts {
        lacks: Some(Missing {
            place: Lacks::Everywhere,
            why: "it asks `wait4` and `waitid` for the CPU time that a child has used, which comes with `getrusage` in slice 4",
        }),
        ..Facts::of(Case::plain("waits"))
    }],
);
