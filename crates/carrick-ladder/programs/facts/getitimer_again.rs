use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "getitimer_again",
    &[Facts {
        due: Due::With(Slice(5)),
        ..Facts::of(Case::plain("getitimer_again"))
    }],
);
