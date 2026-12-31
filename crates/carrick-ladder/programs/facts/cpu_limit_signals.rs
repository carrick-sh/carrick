use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "cpu_limit_signals",
    &[Facts {
        due: Due::Later {
            slice: Slice(5),
            until: Until::AProgramNeedsIt,
            why: "it asks for `RLIMIT_CPU` (#5692)",
        },
        ..Facts::of(Case::plain("cpu_limit_signals"))
    }],
);
