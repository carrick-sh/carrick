use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "cut_short",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it stops with 1. But if a call has come back already, nobody needs what `/proc` was to say, and it goes on",
            ),
            ..Facts::of(Case::plain("cut_short"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            may_never_end: Some("it waits until a child has filled the pipe again"),
            ..Facts::of(Case {
                name: "cut_short-part",
                args: &["part"],
                ..Case::plain("cut_short")
            })
        },
    ],
);
