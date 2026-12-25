use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "robust_list",
    &[
        Facts::of(Case::plain("robust_list")),
        Facts::of(Case {
            name: "robust_list-others",
            args: &["others"],
            ..Case::plain("robust_list")
        }),
    ],
);
