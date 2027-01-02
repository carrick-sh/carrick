use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "opened_twice",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            after: AFTER,
            ..Facts::of(Case::plain("opened_twice"))
        },
        // It makes a file in memory.
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            after: AFTER,
            ..Facts::of(Case {
                name: "opened_twice-memory",
                args: &["memory"],
                ..Case::plain("opened_twice")
            })
        },
    ],
);
