use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "another",
    &[Facts {
        otherwise_in_a_child: Some("it says that it has to be process 1, and does nothing else"),
        after: After::ends(
            &[exits(0), exits(1), exits(2)],
            "its children say how each of their steps has gone, and 2 is for one that should have gone well",
        ),
        may_never_end: Some(
            "it waits for a word from each child, and has the pipe's other end itself",
        ),
        ..Facts::of(Case {
            brings: &["another"],
            ..Case::plain("another")
        })
    }],
);
