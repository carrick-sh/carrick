use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "several_signals",
    &[
        Facts {
            due: Due::With(Slice(5)),
            may_never_end: Some("a child reads a number that a refused write has kept"),
            ..Facts::of(Case::plain("several_signals"))
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it looks into /proc again if it couldn't",
            ),
            ..Facts::of(Case {
                name: "several_signals-threads",
                args: &["threads"],
                ..Case::plain("several_signals")
            })
        },
    ],
);
