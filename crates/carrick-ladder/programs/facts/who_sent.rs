use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "who_sent",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("who_sent"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints how some of its children have ended, and goes on. It stops with 1 if another one ends otherwise",
            ),
            ..Facts::of(Case {
                name: "who_sent-ends",
                args: &["ends"],
                ..Case::plain("who_sent")
            })
        },
    ],
);
