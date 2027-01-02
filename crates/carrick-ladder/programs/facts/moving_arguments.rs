use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "moving_arguments",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("moving_arguments"))
    }],
);
