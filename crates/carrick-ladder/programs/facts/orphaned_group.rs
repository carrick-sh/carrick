use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "orphaned_group",
    &[Facts {
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        ..Facts::of(Case::plain("orphaned_group"))
    }],
);
