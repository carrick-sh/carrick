use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pidfd_execs",
    &[Facts {
        due: Due::With(Slice(5)),
        ..Facts::of(Case::plain("pidfd_execs"))
    }],
);
