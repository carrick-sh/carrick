use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "prctl",
    &[
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::AProgramNeedsIt,
                why: "it asks for the timers' slack, how time is measured, and `PR_SET_KEEPCAPS`. The census has the last of these, 4 times",
            },
            ..Facts::of(Case::plain("prctl"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::AProgramNeedsIt,
                why: "it asks which capabilities there are, and for the securebits. The census has both, 611 and 59 times",
            },
            ..Facts::of(Case {
                name: "prctl-capabilities",
                args: &["capabilities"],
                ..Case::plain("prctl")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::AProgramNeedsIt,
                why: "it asks for a signal when its parent dies, and to get orphans. The census has the signal, 4 times",
            },
            ..Facts::of(Case {
                name: "prctl-family",
                args: &["family"],
                ..Case::plain("prctl")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::AProgramNeedsIt,
                why: "it asks for `PR_SET_MDWE` and `PR_SET_THP_DISABLE`. The census has neither",
            },
            ..Facts::of(Case {
                name: "prctl-memory",
                args: &["memory"],
                ..Case::plain("prctl")
            })
        },
    ],
);
