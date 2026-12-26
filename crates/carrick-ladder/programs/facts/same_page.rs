use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "same_page",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("same_page"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "same_page-fork",
                args: &["fork"],
                ..Case::plain("same_page")
            })
        },
    ],
);
