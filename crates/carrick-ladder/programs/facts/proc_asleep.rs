use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_asleep",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how the parent and each child sleep, and goes on",
        ),
        may_never_end: Some("it polls /proc/<pid>/stat until a parent or a child sleeps"),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("proc_asleep"))
    }],
);
