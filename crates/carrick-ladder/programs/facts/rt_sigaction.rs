use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rt_sigaction",
    &[
        Facts {
            asks_at_its_start: Some("what a signal does before it has said anything"),
            ..Facts::of(Case::plain("rt_sigaction"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_never_end: Some("it waits for a signal from a child, or for a byte from one"),
            ..Facts::of(Case {
                name: "rt_sigaction-children",
                args: &["children"],
                ..Case::plain("rt_sigaction")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "rt_sigaction-exec",
                args: &["exec"],
                ..Case::plain("rt_sigaction")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "rt_sigaction-fault",
                args: &["fault"],
                ..Case::plain("rt_sigaction")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_never_end: Some("it waits in `read` for a signal from a child"),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            ..Facts::of(Case {
                name: "rt_sigaction-handler",
                args: &["handler"],
                ..Case::plain("rt_sigaction")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            otherwise_on_arm64: Some(
                "Linux tells what the CPU has found wrong, and each has its own way to say that. On arm64 a division by 0 is no mistake",
            ),
            ..Facts::of(Case {
                name: "rt_sigaction-traps",
                args: &["traps"],
                ..Case::plain("rt_sigaction")
            })
        },
    ],
);
