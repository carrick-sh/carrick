use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "waits",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each wait has answered, and goes on, however the child has ended",
        ),
        ..Facts::of(Case::plain("waits"))
    }],
);
