use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "list_dots",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it ends at the first call that fails, and says what it answered",
        ),
        ..Facts::of(Case::plain("list_dots"))
    }],
);
