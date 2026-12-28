use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "robust_list",
    &[
        Facts {
            asks_at_its_start: Some("whether it has such a list"),
            ..Facts::of(Case::plain("robust_list"))
        },
        Facts::of(Case {
            name: "robust_list-others",
            args: &["others"],
            ..Case::plain("robust_list")
        }),
    ],
);
