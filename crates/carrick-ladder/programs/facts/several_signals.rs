use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "several_signals",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_never_end: Some("it looks until a child sleeps in its call, or has come out of it"),
            ..Facts::of(Case::plain("several_signals"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_never_end: Some("it looks until a child sleeps in its call, or has come out of it"),
            ..Facts::of(Case {
                name: "several_signals-threads",
                args: &["threads"],
                ..Case::plain("several_signals")
            })
        },
    ],
);
