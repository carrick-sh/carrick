use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rt_sigtimedwait",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("rt_sigtimedwait"))
        },
        Facts {
            due: Due::With(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            may_never_end: Some("it waits for a signal that a lost child would have sent"),
            ..Facts::of(Case {
                name: "rt_sigtimedwait-sleeps",
                args: &["sleeps"],
                ..Case::plain("rt_sigtimedwait")
            })
        },
    ],
);
