use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "tcp_sleepers",
    &[Facts {
        due: Due::AlreadyIn(Slice(8)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        may_never_end: Some(
            "it reads until all has come that its thread wanted to send, and without memory that is less",
        ),
        ..Facts::of(Case::plain("tcp_sleepers"))
    }],
);
