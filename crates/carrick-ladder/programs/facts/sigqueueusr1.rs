use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-signals",
    "sigqueueusr1",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_never_end: Some(
            "if sigqueue fails without memory, the child waits in sigsuspend and the parent waits for it",
        ),
        may_miss: &[NANOSLEEP, GETUID],
        ..Facts::of(Case::plain("sigqueueusr1"))
    }],
);
