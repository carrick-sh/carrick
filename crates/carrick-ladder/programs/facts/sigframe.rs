use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sigframe",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            otherwise_on_arm64: Some(
                "`rt_sigreturn` finds nothing, and then SIGSEGV has another code on each",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and `mprotect` expects ENOMEM where nothing is",
            ),
            ..Facts::of(Case::plain("sigframe"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on. Without a child it gives up",
            ),
            ..Facts::of(Case {
                name: "sigframe-faults",
                args: &["faults"],
                ..Case::plain("sigframe")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            otherwise_on_arm64: Some(
                "without `SA_RESTORER` a handler ends the program on x86-64. On arm64 the kernel has a place that it can return to",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "sigframe-restorer",
                args: &["restorer"],
                ..Case::plain("sigframe")
            })
        },
    ],
);
