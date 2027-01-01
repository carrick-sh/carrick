use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "tcp_meets",
    &[Facts {
        due: Due::AlreadyIn(Slice(8)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        may_never_end: Some(
            "it waits in `accept` for its own `connect`, and without memory that never comes",
        ),
        ..Facts::of(Case::plain("tcp_meets"))
    }],
);
