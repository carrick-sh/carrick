use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "reads_input",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, or what a call has answered, and goes on",
        ),
        ..Facts::of(Case {
            input: Input::Counted(200_000),
            ..Case::plain("reads_input")
        })
    }],
);
