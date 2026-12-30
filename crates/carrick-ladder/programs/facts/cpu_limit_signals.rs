use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "cpu_limit_signals",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("cpu_limit_signals"))
    }],
);
