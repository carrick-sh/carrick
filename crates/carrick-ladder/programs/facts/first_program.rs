use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "first_program",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "whoever has lost a child or a call here may be a child itself, and then process 1 only counts or says so",
        ),
        ..Facts::of(Case {
            brings: &["second_program"],
            ..Case::plain("first_program")
        })
    }],
);
