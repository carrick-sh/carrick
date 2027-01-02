use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "unix_rights_full",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("unix_rights_full"))
    }],
);
