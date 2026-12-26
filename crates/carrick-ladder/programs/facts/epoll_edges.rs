use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_edges",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("epoll_edges"))
        },
    ],
);
