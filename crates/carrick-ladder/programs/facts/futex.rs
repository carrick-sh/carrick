use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "futex",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("futex"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: LOCKS_WITH_AN_OWNER,
            },
            ..Facts::of(Case {
                name: "futex-pi",
                args: &["pi"],
                ..Case::plain("futex")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: LOCKS_WITH_AN_OWNER,
            },
            ..Facts::of(Case {
                name: "futex-pi-mistakes",
                args: &["pi-mistakes"],
                ..Case::plain("futex")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: LOCKS_WITH_AN_OWNER,
            },
            ..Facts::of(Case {
                name: "futex-pi-processes",
                args: &["pi-processes"],
                ..Case::plain("futex")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: LOCKS_WITH_AN_OWNER,
            },
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            ..Facts::of(Case {
                name: "futex-pi-signals",
                args: &["pi-signals"],
                ..Case::plain("futex")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            may_never_end: Some(
                "the parent waits for a child that stumbled before reaching the futex",
            ),
            ..Facts::of(Case {
                name: "futex-processes",
                args: &["processes"],
                ..Case::plain("futex")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "futex-robust",
                args: &["robust"],
                ..Case::plain("futex")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            may_never_end: Some(
                "it sleeps for ever until a child sends it signals or wakes it, and that child has stumbled",
            ),
            ..Facts::of(Case {
                name: "futex-signals",
                args: &["signals"],
                ..Case::plain("futex")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "futex-threads",
                args: &["threads"],
                ..Case::plain("futex")
            })
        },
    ],
);
