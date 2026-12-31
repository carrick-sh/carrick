use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "signalfd4",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("signalfd4"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "signalfd4-others",
                args: &["others"],
                ..Case::plain("signalfd4")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it watches a signal descriptor in an epoll set (#5693)",
            },
            ..Facts::of(Case {
                name: "signalfd4-epoll",
                args: &["epoll"],
                ..Case::plain("signalfd4")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            may_never_end: Some("it reads from a signalfd what a child of it sends"),
            ..Facts::of(Case {
                name: "signalfd4-read",
                args: &["read"],
                ..Case::plain("signalfd4")
            })
        },
    ],
);
