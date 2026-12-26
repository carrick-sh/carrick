use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "moved_late",
    &[Facts {
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it only looks whether a child has ended, and not how",
        ),
        ..Facts::of(Case::plain("moved_late"))
    }],
);
