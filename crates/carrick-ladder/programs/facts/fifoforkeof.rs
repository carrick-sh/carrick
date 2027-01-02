use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-6",
    "fifoforkeof",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory or a child it says so and ends, and else it prints what happened",
        ),
        may_miss: &[EPOLL_CREATE1, EPOLL_PWAIT],
        ..Facts::of(Case::plain("fifoforkeof"))
    }],
);
