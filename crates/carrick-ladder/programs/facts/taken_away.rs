use crate::facts::*;

// Each of its sides has a CPU of its own. With only one CPU nothing can meet: then it asks a few times, says the same and ends the same.
pub const PROGRAM: Program = Program::manual(
    "taken_away",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            stumbles: Stumbles::AtNight("one run takes up to 3 seconds, on Linux too"),
            after: After::ends(
                &[exits(0), exits(1)],
                "a writer that is lost hasn't ended by SIGSEGV, and it counts these",
            ),
            may_never_end: Some("it waits until the writer has begun"),
            ..Facts::of(Case::plain("taken_away"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            stumbles: Stumbles::AtNight("one run takes up to 3 seconds, on Linux too"),
            may_never_end: Some("it waits until the reader has begun"),
            ..Facts::of(Case {
                name: "taken_away-reads",
                args: &["reads"],
                ..Case::plain("taken_away")
            })
        },
    ],
);
