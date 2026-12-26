use crate::facts::*;

const WITH_BYTES: Case = Case {
    input: Input::Counted(200_000),
    ..Case::plain("polls_input")
};
pub const PROGRAM: Program = Program::manual(
    "polls_input",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(WITH_BYTES)
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "polls_input-end",
                args: &["end"],
                ..WITH_BYTES
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "polls_input-nothing",
                args: &["nothing"],
                ..Case::plain("polls_input")
            })
        },
    ],
);
