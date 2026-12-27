use crate::facts::*;

const TGKILL: Miss = Miss {
    name: "tgkill",
    call: both(234, 131),
    why: "tgkill, which only waits until a thread's number is free",
};
pub const PROGRAM: Program = Program::manual(
    "cpuclocks",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            may_miss: &[TGKILL],
            ..Facts::of(Case::plain("cpuclocks"))
        },
        // What a child that has ended has used comes in slice 5, with all the times of children (owner, 2026-12-27).
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "cpuclocks-ended",
                args: &["ended"],
                ..Case::plain("cpuclocks")
            })
        },
    ],
);
