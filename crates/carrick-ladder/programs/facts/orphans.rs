use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "orphans",
    &[
        Facts {
            otherwise_in_a_child: Some("only process 1 inherits orphans"),
            after: After::ends(
                &[exits(1), exits(92)],
                "before it has any children, it tries a pipe, and 92 says that this had no room for a byte",
            ),
            may_never_end: Some(
                "it waits for a word from each child, and has the pipe's other end itself",
            ),
            ..Facts::of(Case::plain("orphans"))
        },
        Facts {
            after: After::ends(
                &[exits(1), exits(5), exits(92)],
                "before it has any children, it tries a pipe, and 92 says that this had no room for a byte",
            ),
            may_never_end: Some(
                "it waits for a word from each child, and has the pipe's other end itself",
            ),
            container: Some(Container::Never(
                "its children fork for ever, and only the end of process 1 ends them",
            )),
            ..Facts::of(Case {
                name: "orphans-crowd",
                args: &["crowd"],
                ..Case::plain("orphans")
            })
        },
    ],
);
