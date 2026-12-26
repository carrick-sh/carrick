use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_sets",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("epoll_sets"))
        },
        Facts {
            due: Due::With(Slice(5)),
            may_never_end: Some("it and its children wait for each other"),
            ..Facts::of(Case {
                name: "epoll_sets-others",
                args: &["others"],
                ..Case::plain("epoll_sets")
            })
        },
    ],
);
