use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "tkill",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("tkill"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "tkill-threads",
                args: &["threads"],
                ..Case::plain("tkill")
            })
        },
    ],
);
