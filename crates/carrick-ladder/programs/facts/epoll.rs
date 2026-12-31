use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("epoll"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it lets one epoll set watch another (#5693)",
            },
            ..Facts::of(Case {
                name: "epoll-within",
                args: &["within"],
                ..Case::plain("epoll")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "epoll-nanoseconds",
                args: &["nanoseconds"],
                ..Case::plain("epoll")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            may_never_end: Some("it waits at a set for a signal from a child"),
            otherwise_on_arm64: Some("it asks for calls that only x86-64 has"),
            ..Facts::of(Case {
                name: "epoll-old",
                args: &["old"],
                ..Case::plain("epoll")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            may_never_end: Some("it waits at a set for a signal from a child"),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            ..Facts::of(Case {
                name: "epoll-signals",
                args: &["signals"],
                ..Case::plain("epoll")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "epoll-wait",
                args: &["wait"],
                ..Case::plain("epoll")
            })
        },
    ],
);
