use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what a call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "gone_folder",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: AFTER,

        ..Facts::of(Case::plain("gone_folder"))
    }],
);
