use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "new_code",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        ..Facts::of(Case {
            brings: &["new_code"],
            ..Case::plain("new_code")
        })
    }],
);
