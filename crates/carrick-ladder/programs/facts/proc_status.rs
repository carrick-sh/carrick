use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_status",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it prints what each /proc/<pid>/status call answered, and goes on",
        ),
        may_never_end: Some(
            "it polls /proc/<pid>/syscall and /proc/<pid>/stat until a sibling or child reaches its state",
        ),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("proc_status"))
    }],
);
