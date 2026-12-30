use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "handler_helps",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "if opening or reading /proc fails without memory, it tries again and goes on to finish",
        ),
        ..Facts::of(Case::plain("handler_helps"))
    }],
);
