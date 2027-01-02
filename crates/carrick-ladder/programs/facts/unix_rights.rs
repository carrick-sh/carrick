use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "unix_rights",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        may_never_end: Some("it waits in `read` for a byte that it couldn't write"),
        ..Facts::of(Case::plain("unix_rights"))
    }],
);
