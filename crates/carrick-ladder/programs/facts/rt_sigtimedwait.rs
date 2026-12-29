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
            ..Facts::of(Case {
                name: "rt_sigtimedwait-sleeps",
                args: &["sleeps"],
                ..Case::plain("rt_sigtimedwait")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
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
