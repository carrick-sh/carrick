use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-waits",
    "pollevent",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        stumbles: Stumbles::AtNight(
            "one run takes more than a second, because its 32 threads wait for timers of one second",
        ),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_miss: &[FUTEX, GETTID, PIPE2, EPOLL_CREATE1, EPOLL_PWAIT],
        ..Facts::of(Case::plain("pollevent"))
    }],
);
