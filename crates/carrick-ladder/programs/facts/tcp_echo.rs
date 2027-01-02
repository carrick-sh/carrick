use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "tcp_echo",
    &[Facts {
        due: Due::AlreadyIn(Slice(8)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        may_never_end: Some(
            "its child sends what it waits for, and without memory that child ends",
        ),
        ..Facts::of(Case::plain("tcp_echo"))
    }],
);
