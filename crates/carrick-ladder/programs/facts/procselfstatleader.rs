use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "procselfstatleader",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it stops with 1 if a setup or /proc call fails without memory, and else finishes with 0",
        ),
        may_never_end: Some("the sibling polls /proc/<pid>/stat until the leader reaches Z"),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("procselfstatleader"))
    }],
);
