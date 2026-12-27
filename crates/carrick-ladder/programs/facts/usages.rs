use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "usages",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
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
