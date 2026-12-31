use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "itimer_prof_threads",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("itimer_prof_threads"))
    }],
);
