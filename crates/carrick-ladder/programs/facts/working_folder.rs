use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "working_folder",
    &[
        Facts::of(Case::plain("working_folder")),
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::ItsCalls,
                why: "`fchdir` comes with slice 6",
            },
            ..Facts::of(Case {
                name: "working_folder-fchdir",
                args: &["fchdir"],
                ..Case::plain("working_folder")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "working_folder-threads",
                args: &["threads"],
                ..Case::plain("working_folder")
            })
        },
    ],
);
