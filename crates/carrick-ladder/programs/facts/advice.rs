use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "advice",
    &[
        Facts {
            due: Due::With(Slice(3)),
            ..Facts::of(Case::plain("advice"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::AProgramNeedsIt,
                why: "it asks for `DONTFORK` and `WIPEONFORK`",
            },
            ..Facts::of(Case {
                name: "advice-children",
                args: &["children"],
                ..Case::plain("advice")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::ItsCalls,
                why: "it calls `mlock`",
            },
            ..Facts::of(Case {
                name: "advice-rare",
                args: &["rare"],
                ..Case::plain("advice")
            })
        },
    ],
);
