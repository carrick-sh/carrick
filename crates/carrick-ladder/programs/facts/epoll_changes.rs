use crate::facts::*;

const CLOSE: Miss = Miss {
    name: "close",
    call: both(3, 57),
    why: "close: this case only closes what it has read from in `/proc`",
};

pub const PROGRAM: Program = Program::manual(
    "epoll_changes",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("epoll_changes"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it lets one epoll set watch another (#5693)",
            },
            may_miss: &[CLOSE],
            ..Facts::of(Case {
                name: "epoll_changes-within",
                args: &["within"],
                ..Case::plain("epoll_changes")
            })
        },
    ],
);
