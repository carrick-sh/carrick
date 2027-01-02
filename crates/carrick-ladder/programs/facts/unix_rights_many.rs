use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "unix_rights_many",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        may_miss: &[SETUID],
        ..Facts::of(Case::plain("unix_rights_many"))
    }],
);
