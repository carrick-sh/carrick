use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "taken_away",
    &[
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "a writer that is lost hasn't ended by SIGSEGV, and it counts these",
            ),
            may_never_end: Some("it waits until the writer has begun"),
            ..Facts::of(Case::plain("taken_away"))
        },
        Facts {
            due: Due::With(Slice(4)),
            may_never_end: Some("it waits until the reader has begun"),
            ..Facts::of(Case {
                name: "taken_away-reads",
                args: &["reads"],
                ..Case::plain("taken_away")
            })
        },
    ],
);
