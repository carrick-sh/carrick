use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_syscall",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints what each /proc/<pid>/syscall call answered, and goes on",
            ),
            may_never_end: Some(
                "it polls /proc/<pid>/stat and /proc/<pid>/syscall until a child or sibling reaches its state",
            ),
            may_miss: &[SCHED_YIELD],
            ..Facts::of(Case::plain("proc_syscall"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints what /proc/<pid>/syscall answered for a stopped child, and goes on",
            ),
            may_never_end: Some(
                "it polls /proc/<pid>/stat until a child reaches its state before SIGSTOP",
            ),
            may_miss: &[SCHED_YIELD],
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "proc_syscall-stopped",
                args: &["stopped"],
                ..Case::plain("proc_syscall")
            })
        },
    ],
);
