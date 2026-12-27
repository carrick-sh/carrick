use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sysinfo_threads",
    &[Facts {
        due: Due::With(Slice(4)),
        ..Facts::of(Case::plain("sysinfo_threads"))
    }],
);
