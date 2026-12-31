use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "forks_under_a_timer",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it stops with 1 if a setup or fork call fails without memory, and else finishes with 0",
        ),
        ..Facts::of(Case::plain("forks_under_a_timer"))
    }],
);
