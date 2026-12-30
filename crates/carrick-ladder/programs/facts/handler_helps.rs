use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "handler_helps",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("handler_helps"))
    }],
);
