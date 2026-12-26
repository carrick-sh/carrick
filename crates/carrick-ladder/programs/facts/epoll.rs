use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll",
    &[
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("epoll"))
        },
        Facts {
            due: Due::With(Slice(5)),
            may_never_end: Some(
                "it waits for a byte that a child writes, and for a child's signal",
            ),
            ..Facts::of(Case {
                name: "epoll-nanoseconds",
                args: &["nanoseconds"],
                ..Case::plain("epoll")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some("it asks for calls that only x86-64 has"),
            may_never_end: Some("it waits for a signal from a child"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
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
            may_never_end: Some("it waits for a signal from a child"),
            ..Facts::of(Case {
                name: "epoll-signals",
                args: &["signals"],
                ..Case::plain("epoll")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            may_never_end: Some("it waits for a byte that a child writes"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "epoll-wait",
                args: &["wait"],
                ..Case::plain("epoll")
            })
        },
    ],
);
