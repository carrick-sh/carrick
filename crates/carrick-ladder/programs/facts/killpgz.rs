use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "killpgz",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it stops with 1 if a setup or /proc call fails without memory, and else finishes with 0",
        ),
        may_never_end: Some("it waits for its child to stop and exit"),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("killpgz"))
    }],
);
