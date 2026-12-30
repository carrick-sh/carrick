use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_shape",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what a call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("epoll_shape"))
    }],
);
