use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "clone3",
    &[Facts {
        due: Due::With(Slice(4)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("clone3"))
    }],
);
