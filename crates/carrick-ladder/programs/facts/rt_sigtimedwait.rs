use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rt_sigtimedwait",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered and what has come, and goes on",
            ),
            ..Facts::of(Case::plain("rt_sigtimedwait"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            may_never_end: Some("it waits for a signal from a child"),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            ..Facts::of(Case {
                name: "rt_sigtimedwait-sleeps",
                args: &["sleeps"],
                ..Case::plain("rt_sigtimedwait")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            ..Facts::of(Case {
                name: "rt_sigtimedwait-open",
                args: &["open"],
                ..Case::plain("rt_sigtimedwait")
            })
        },
    ],
);
