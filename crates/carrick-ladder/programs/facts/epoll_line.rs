use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_line",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("epoll_line"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "epoll_line-threads",
                args: &["threads"],
                ..Case::plain("epoll_line")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "epoll_line-news",
                args: &["news"],
                ..Case::plain("epoll_line")
            })
        },
    ],
);
