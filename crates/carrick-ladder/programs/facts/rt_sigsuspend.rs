use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rt_sigsuspend",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case::plain("rt_sigsuspend"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            otherwise_on_arm64: Some("it asks for calls that only x86-64 has"),
            may_never_end: Some("it sleeps until a child sends it a signal"),
            ..Facts::of(Case {
                name: "rt_sigsuspend-pause",
                args: &["pause"],
                ..Case::plain("rt_sigsuspend")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            may_never_end: Some("it sleeps until a child sends it a signal"),
            ..Facts::of(Case {
                name: "rt_sigsuspend-sleeps",
                args: &["sleeps"],
                ..Case::plain("rt_sigsuspend")
            })
        },
    ],
);
