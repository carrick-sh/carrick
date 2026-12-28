use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "threads_fork",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts the children that ended otherwise",
            ),
            ..Facts::of(Case::plain("threads_fork"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts the children that ended otherwise",
            ),
            may_never_end: Some("its children wait until all of them are there"),
            ..Facts::of(Case {
                name: "threads_fork-vfork",
                args: &["vfork"],
                ..Case::plain("threads_fork")
            })
        },
    ],
);
