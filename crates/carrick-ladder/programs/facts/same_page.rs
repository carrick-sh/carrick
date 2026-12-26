use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "same_page",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("same_page"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            may_never_end: Some("its threads wait for the child before each page"),
            ..Facts::of(Case {
                name: "same_page-fork",
                args: &["fork"],
                ..Case::plain("same_page")
            })
        },
    ],
);
