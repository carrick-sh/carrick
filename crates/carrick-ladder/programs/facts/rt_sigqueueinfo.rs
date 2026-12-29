use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rt_sigqueueinfo",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("rt_sigqueueinfo"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "rt_sigqueueinfo-queue",
                args: &["queue"],
                ..Case::plain("rt_sigqueueinfo")
            })
        },
    ],
);
