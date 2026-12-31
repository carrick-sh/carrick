use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_sets",
    &[
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it lets one set watch another. No program that the step has to run does that (#5693)",
            },
            ..Facts::of(Case::plain("epoll_sets"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            may_never_end: Some("it waits at a set for what a child writes"),
            ..Facts::of(Case {
                name: "epoll_sets-others",
                args: &["others"],
                ..Case::plain("epoll_sets")
            })
        },
    ],
);
