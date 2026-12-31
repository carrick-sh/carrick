use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-waits",
    "epollzonepingpong",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(3), exits(101), ABORTS],
            "without its child or memory it panics, aborts or gives up with 3, and else it prints what happened",
        ),
        may_never_end: Some("it waits without a time for what its child writes"),
        may_miss: &[FUTEX, GETTID, EPOLL_CREATE1, EPOLL_PWAIT, EVENTFD2],
        ..Facts::of(Case::plain("epollzonepingpong"))
    }],
);
