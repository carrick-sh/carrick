use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_changes",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("epoll_changes"))
        },
    ],
);
