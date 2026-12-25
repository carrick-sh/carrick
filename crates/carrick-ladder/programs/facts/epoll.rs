use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("epoll"))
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
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some("it asks for calls that only x86-64 has"),
            ..Facts::of(Case {
                name: "epoll-old",
                args: &["old"],
                ..Case::plain("epoll")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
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
