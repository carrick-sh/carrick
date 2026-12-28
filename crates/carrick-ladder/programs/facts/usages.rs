use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "usages",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "without the other process on its CPU a yield counts for nothing, and it says so",
            ),
            ..Facts::of(Case::plain("usages"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "usages-becomes",
                args: &["becomes"],
                brings: &["usages"],
                ..Case::plain("usages")
            })
        },
    ],
);
