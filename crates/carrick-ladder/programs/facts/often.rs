use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "often",
    &[Facts {
        after: After::ends(
            &[exits(3), exits(4)],
            "it has a code for each thing that can go wrong: no number for a file, and no new program",
        ),
        ..Facts::of(Case {
            args: &["2000"],
            brings: &["often"],
            ..Case::plain("often")
        })
    }],
);
