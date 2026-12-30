use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_status",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints what each /proc/<pid>/status call answered, and goes on",
            ),
            may_never_end: Some(
                "it polls /proc/<pid>/syscall and /proc/<pid>/stat until a sibling or child reaches its state",
            ),
            may_miss: &[SCHED_YIELD],
            otherwise_on_linux: &[OlderLinux {
                version: OlderLinuxVersion::new(6, 12),
                archs: &[TargetArch::X86_64],
                why: "Linux 6.12 keeps SigPnd on a zombie process and an exited leader; Linux 7.0 clears it",
            }],
            ..Facts::of(Case::plain("proc_status"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints SigBlk while a sibling sleeps in rt_sigtimedwait, and goes on",
            ),
            may_never_end: Some(
                "it polls /proc/<pid>/syscall until the sibling sleeps in rt_sigtimedwait",
            ),
            may_miss: &[SCHED_YIELD],
            due: Due::Later {
                slice: Slice(5),
                until: Until::ItsCalls,
                why: "sleeps in rt_sigtimedwait (5.4)",
            },
            ..Facts::of(Case {
                name: "proc_status-sigtimedwait",
                args: &["sigtimedwait"],
                ..Case::plain("proc_status")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints State for a stopped child, and goes on",
            ),
            may_never_end: Some("it polls /proc/<pid>/syscall until the child sleeps in read"),
            may_miss: &[SCHED_YIELD],
            ..Facts::of(Case {
                name: "proc_status-stopped",
                args: &["stopped"],
                ..Case::plain("proc_status")
            })
        },
    ],
);
