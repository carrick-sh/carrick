use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sched_setaffinity",
    &[
        Facts {
            cpus: Cpus::Two("needs two CPUs to test restricting to one"),
            ..Facts::of(Case::plain("sched_setaffinity"))
        },
        Facts {
            cpus: Cpus::Two("needs two CPUs to test restricting to one"),
            ..Facts::of(Case {
                name: "sched_setaffinity-exec",
                args: &["exec"],
                ..Case::plain("sched_setaffinity")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "sched_setaffinity-others",
                args: &["others"],
                ..Case::plain("sched_setaffinity")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "sched_setaffinity-threads",
                args: &["threads"],
                ..Case::plain("sched_setaffinity")
            })
        },
    ],
);
