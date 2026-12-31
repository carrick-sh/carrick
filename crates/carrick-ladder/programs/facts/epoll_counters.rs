use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_counters",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("epoll_counters"))
    }],
);
