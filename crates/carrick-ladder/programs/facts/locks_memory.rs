use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "locks_memory",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on. Without a child or a mapping it gives up",
        ),
        ..Facts::of(Case::plain("locks_memory"))
    }],
);
