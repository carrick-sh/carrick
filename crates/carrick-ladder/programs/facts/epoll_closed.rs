use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_closed",
    &[Facts {
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("epoll_closed"))
    }],
);
