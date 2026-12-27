use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "descriptors_beside",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts the calls and the children that say something else",
            ),
            stumbles: Stumbles::InParts(
                "with slow waits all places took 1,060 s on one CPU, and without memory a quarter took over 960 s, which is all that a test has",
            ),
            may_never_end: Some("it waits until half of a thread's `write` has come"),
            ..Facts::of(Case::plain("descriptors_beside"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts the new programs that find a number open, and one that nobody can ask about counts as open",
            ),
            ..Facts::of(Case {
                name: "descriptors_beside-exec",
                args: &["exec"],
                ..Case::plain("descriptors_beside")
            })
        },
    ],
);
