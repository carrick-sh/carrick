use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_edges",
    &[Facts {
        due: Due::Later {
            slice: Slice(5),
            until: Until::Slice(8),
            why: "it needs a stream of two sockets, and a set that watches a signalfd (#5693)",
        },
        ..Facts::of(Case::plain("epoll_edges"))
    }],
);
