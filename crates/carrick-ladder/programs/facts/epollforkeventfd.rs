use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-waits",
    "epollforkeventfd",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_never_end: Some("it waits without a time for what its child writes"),
        may_miss: &[NANOSLEEP, EPOLL_CREATE1, EPOLL_PWAIT, EVENTFD2],
        ..Facts::of(Case::plain("epollforkeventfd"))
    }],
);
