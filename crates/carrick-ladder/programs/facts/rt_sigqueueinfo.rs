use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rt_sigqueueinfo",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered and what has come, and goes on",
            ),
            ..Facts::of(Case::plain("rt_sigqueueinfo"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered and what has come, and goes on",
            ),
            ..Facts::of(Case {
                name: "rt_sigqueueinfo-queue",
                args: &["queue"],
                ..Case::plain("rt_sigqueueinfo")
            })
        },
    ],
);
