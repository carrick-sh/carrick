use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sigframe",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            otherwise_on_arm64: Some(
                "`rt_sigreturn` finds nothing, and then SIGSEGV has another code on each",
            ),
            ..Facts::of(Case::plain("sigframe"))
        },
        Facts {
            due: Due::With(Slice(5)),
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
            ..Facts::of(Case {
                name: "sigframe-restorer",
                args: &["restorer"],
                ..Case::plain("sigframe")
            })
        },
    ],
);
