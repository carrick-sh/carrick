use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-rest",
    "clone3exithandled",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_never_end: Some(
            "waits in sigsuspend for a child SIGCHLD that never comes if the child fails",
        ),
        ..Facts::of(Case::plain("clone3exithandled"))
    }],
);
