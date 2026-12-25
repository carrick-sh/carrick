use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "readonly",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            ..Facts::of(Case::plain("readonly"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            ..Facts::of(Case {
                name: "readonly-access",
                args: &["access"],
                ..Case::plain("readonly")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::Slice(6),
                why: "somebody runs that program, and Linux says ETXTBSY. Carrick says EROFS on purpose, until files can be written",
            },
            image: Image::Yardstick,
            ..Facts::of(Case {
                name: "readonly-running",
                args: &["running"],
                ..Case::plain("readonly")
            })
        },
    ],
);
