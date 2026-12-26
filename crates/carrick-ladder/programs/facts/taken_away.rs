use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "taken_away",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("taken_away"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "taken_away-reads",
                args: &["reads"],
                ..Case::plain("taken_away")
            })
        },
    ],
);
