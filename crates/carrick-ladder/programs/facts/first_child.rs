use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "first_child",
    &[
        Facts::of(Case::plain("first_child")),
        Facts::of(Case {
            name: "first_child-child",
            args: &["child"],
            ..Case::plain("first_child")
        }),
    ],
);
