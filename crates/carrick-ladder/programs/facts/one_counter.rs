use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "one_counter",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("one_counter"))
        },
    ],
);
