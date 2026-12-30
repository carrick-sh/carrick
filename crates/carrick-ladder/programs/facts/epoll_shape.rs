use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_shape",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("epoll_shape"))
    }],
);
