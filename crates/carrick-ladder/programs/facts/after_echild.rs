use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "after_echild",
    &[Facts {
        otherwise_in_a_child: Some("it says that it has to be process 1, and does nothing else"),
        after: After::ends(
            &[exits(0), exits(1)],
            "nobody asks how each of its many children has ended",
        ),
        ..Facts::of(Case::plain("after_echild"))
    }],
);
