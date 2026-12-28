use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "init",
    &[Facts {
        after: After::ends(
            &[exits(1), exits(5)],
            "it wants a word from each child. If one is lost after that, it goes on to its end",
        ),
        may_never_end: Some(
            "it waits for a word from each child, and has the pipe's other end itself",
        ),
        container: Some(Container::Never(
            "its children go on for ever, and only the end of process 1 ends them",
        )),
        ..Facts::of(Case::plain("init"))
    }],
);
