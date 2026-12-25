use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "pingpong",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        may_never_end: Some(
            "it writes to its child until the pipe is full, and has the pipe's other end itself",
        ),
        ..Facts::of(Case {
            args: &["5000"],
            ..Case::plain("pingpong")
        })
    }],
);
