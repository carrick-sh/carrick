use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "one_position",
    &[
        Facts {
            due: Due::With(Slice(3)),
            ..Facts::of(Case::plain("one_position"))
        },
        Facts {
            due: Due::With(Slice(3)),
            ..Facts::of(Case {
                name: "one_position-together",
                args: &["together"],
                ..Case::plain("one_position")
            })
        },
    ],
);
