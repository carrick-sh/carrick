use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "parent_leaves",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("parent_leaves"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "parent_leaves-threads",
                args: &["threads"],
                ..Case::plain("parent_leaves")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "parent_leaves-number",
                args: &["number"],
                ..Case::plain("parent_leaves")
            })
        },
    ],
);
