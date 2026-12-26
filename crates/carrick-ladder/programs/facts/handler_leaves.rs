use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "handler_leaves",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("handler_leaves"))
        },
    ],
);
