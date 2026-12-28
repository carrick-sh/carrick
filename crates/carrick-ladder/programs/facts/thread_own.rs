use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "thread_own",
    &[
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::Slice(5),
                why: "#5329, before slice 4 closes",
            },
            ..Facts::of(Case::plain("thread_own"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::Slice(5),
                why: "#5329, before slice 4 closes",
            },
            ..Facts::of(Case {
                name: "thread_own-family",
                args: &["family"],
                ..Case::plain("thread_own")
            })
        },
    ],
);
