use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "handler_helps",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "without memory clone or pipe2 can fail and stop it with 1, or opening/reading /proc may be retried and it finishes with 0",
        ),
        ..Facts::of(Case::plain("handler_helps"))
    }],
);
