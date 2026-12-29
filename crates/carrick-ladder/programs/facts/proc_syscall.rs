use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_syscall",
    &[
        Facts {
            container: Some(Container::Otherwise(
                "in Docker root lacks CAP_SYS_PTRACE so reading another process's /proc/<pid>/syscall follows the same rule as get_robust_list (EPERM), whereas outside a container root has CAP_SYS_PTRACE",
            )),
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
            otherwise_on_arm64: Some(
                "when stopped by SIGSTOP while sleeping in read, Linux 7.0 on arm64 reports `-1 0x<sp> 0x<pc>` while x86-64 reports the read syscall with 9 fields",
            ),
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "proc_syscall-stopped",
                args: &["stopped"],
                ..Case::plain("proc_syscall")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints what /proc/<pid>/syscall answered from another uid, and goes on",
            ),
            may_never_end: Some("it polls /proc/<pid>/stat until a same-uid child sleeps in read"),
            may_miss: &[SCHED_YIELD],
            due: Due::Later {
                slice: Slice(5),
                until: Until::ItsCalls,
                why: "switches to a non-root uid via setuid(2) to check ptrace access on /proc/<pid>/syscall; multi-user credentials come after slice 5",
            },
            ..Facts::of(Case {
                name: "proc_syscall-other-user",
                args: &["other-user"],
                ..Case::plain("proc_syscall")
            })
        },
    ],
);
