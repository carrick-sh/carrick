use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "readonly",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                files: Files::Of(Image::Yardstick),
                ..Case::plain("readonly")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                files: Files::Of(Image::Yardstick),
                name: "readonly-access",
                args: &["access"],
                ..Case::plain("readonly")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::AProgramNeedsIt,
                why: "somebody runs that program, and Linux says ETXTBSY. Carrick says EROFS on purpose: a root that can only be read has no layer, and so no place for a note that somebody runs the file",
            },
            ..Facts::of(Case {
                files: Files::Of(Image::Yardstick),
                name: "readonly-running",
                args: &["running"],
                ..Case::plain("readonly")
            })
        },
    ],
);
