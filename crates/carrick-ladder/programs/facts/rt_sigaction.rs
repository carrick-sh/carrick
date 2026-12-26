use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rt_sigaction",
    &[
        Facts::of(Case::plain("rt_sigaction")),
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it kills some of its children itself, and says how each has ended",
            ),
            may_never_end: Some("somebody waits for what a lost child would have done"),
            ..Facts::of(Case {
                name: "rt_sigaction-children",
                args: &["children"],
                ..Case::plain("rt_sigaction")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "rt_sigaction-exec",
                args: &["exec"],
                ..Case::plain("rt_sigaction")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered and how a child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "rt_sigaction-fault",
                args: &["fault"],
                ..Case::plain("rt_sigaction")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_never_end: Some("somebody waits for what a lost child would have done"),
            ..Facts::of(Case {
                name: "rt_sigaction-handler",
                args: &["handler"],
                ..Case::plain("rt_sigaction")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some(
                "Linux tells what the CPU has found wrong, and each has its own way to say that. On arm64 a division by 0 is no mistake",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "rt_sigaction-traps",
                args: &["traps"],
                ..Case::plain("rt_sigaction")
            })
        },
    ],
);
