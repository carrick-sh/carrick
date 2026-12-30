use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pidfd_wakes",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("pidfd_wakes"))
    }],
);
