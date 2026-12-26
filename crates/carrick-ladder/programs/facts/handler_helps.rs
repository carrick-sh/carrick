use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "handler_helps",
    &[Facts {
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        may_never_end: Some(
            "somebody waits for a number that a lost write or a lost child has kept",
        ),
        ..Facts::of(Case::plain("handler_helps"))
    }],
);
