use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rt_sigsuspend",
    &[
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how a child has ended, and goes on",
            ),
            ..Facts::of(Case::plain("rt_sigsuspend"))
        },
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some("it asks for calls that only x86-64 has"),
            may_never_end: Some("it waits for a signal that a lost child would have sent"),
            ..Facts::of(Case {
                name: "rt_sigsuspend-pause",
                args: &["pause"],
                ..Case::plain("rt_sigsuspend")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            may_never_end: Some("it waits for a signal that a lost child would have sent"),
            ..Facts::of(Case {
                name: "rt_sigsuspend-sleeps",
                args: &["sleeps"],
                ..Case::plain("rt_sigsuspend")
            })
        },
    ],
);
