use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_numbers",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("epoll_numbers"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::Slice(8),
                why: "it needs a stream of two sockets",
            },
            ..Facts::of(Case {
                name: "epoll_numbers-threads",
                args: &["threads"],
                ..Case::plain("epoll_numbers")
            })
        },
    ],
);
