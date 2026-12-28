use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "refusedforks",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it wants to be refused, and tries half as much then. How its children have ended, it doesn't ask",
        ),
        container: Some(Container::Never(
            "it is promised more memory than the machine has, and nobody else may make a process meanwhile",
        )),
        ..Facts::of(Case::plain("refusedforks"))
    }],
);
