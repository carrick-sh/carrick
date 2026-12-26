use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "behind_the_end",
    &[
        Facts::of(Case::plain("behind_the_end")),
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "behind_the_end-handlers",
                args: &["handlers"],
                ..Case::plain("behind_the_end")
            })
        },
    ],
);
