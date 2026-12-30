use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "signalfd_wakes",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what a call has answered, and goes on",
        ),
        may_never_end: Some("it waits until a child of it says that it's done"),
        ..Facts::of(Case::plain("signalfd_wakes"))
    }],
);
