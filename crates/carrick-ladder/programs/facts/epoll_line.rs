use crate::facts::*;

const CLOSE: Miss = Miss {
    name: "close",
    call: both(3, 57),
    why: "close: this case only closes what it has read from in `/proc`",
};

pub const PROGRAM: Program = Program::manual(
    "epoll_line",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("epoll_line"))
        },
        Facts {
            due: Due::With(Slice(5)),
            may_miss: &[CLOSE],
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
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "epoll_line-hole",
                args: &["hole"],
                ..Case::plain("epoll_line")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "whoever leaves something in the inner set hears of no more there, on purpose: `docs/linux.md`, \"Different on purpose\"",
            },
            ..Facts::of(Case {
                name: "epoll_line-untaken",
                args: &["untaken"],
                ..Case::plain("epoll_line")
            })
        },
    ],
);
