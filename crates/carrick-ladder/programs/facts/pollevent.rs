use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-waits",
    "pollevent",
    &[Facts {
        // missing poll/ppoll/select/epoll/eventfd/timerfd (5.6/5.7/5.8)
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_miss: &[FUTEX, GETTID, PIPE2, EPOLL_CREATE1, EPOLL_PWAIT],
        ..Facts::of(Case::plain("pollevent"))
    }],
);
