use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "below_the_stack",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, or what a call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("below_the_stack"))
    }],
);
