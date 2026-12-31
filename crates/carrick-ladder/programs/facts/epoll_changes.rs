use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_changes",
    &[Facts {
        due: Due::Later {
            slice: Slice(5),
            until: Until::AProgramNeedsIt,
            why: "one part puts a set into a set. No program that the step has to run does that (#5693)",
        },
        ..Facts::of(Case::plain("epoll_changes"))
    }],
);
