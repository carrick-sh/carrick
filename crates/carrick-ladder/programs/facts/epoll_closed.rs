use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_closed",
    &[Facts {
        due: Due::Later {
            slice: Slice(5),
            until: Until::Slice(8),
            why: "it needs a stream of two sockets",
        },
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("epoll_closed"))
    }],
);
