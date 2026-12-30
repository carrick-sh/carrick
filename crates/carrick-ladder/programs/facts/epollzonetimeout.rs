use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-waits",
    "epollzonetimeout",
    &[Facts {
        // missing epoll (5.7)
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_miss: &[FUTEX, GETTID, EPOLL_CREATE1, EPOLL_PWAIT],
        ..Facts::of(Case::plain("epollzonetimeout"))
    }],
);
