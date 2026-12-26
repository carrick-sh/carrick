use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "polls_input",
    &[
        Facts {
            due: Due::With(Slice(3)),
            ..Facts::of(Case {
                input: Input::Counted(200_000),
                ..Case::plain("polls_input")
            })
        },
        Facts {
            due: Due::With(Slice(3)),
            ..Facts::of(Case {
                name: "polls_input-nothing",
                args: &["nothing"],
                ..Case::plain("polls_input")
            })
        },
    ],
);
