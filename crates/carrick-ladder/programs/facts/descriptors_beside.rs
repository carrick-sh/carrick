use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "descriptors_beside",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("descriptors_beside"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "descriptors_beside-exec",
                args: &["exec"],
                ..Case::plain("descriptors_beside")
            })
        },
    ],
);
