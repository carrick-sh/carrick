use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "cpu_limit",
    &[
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it asks for `RLIMIT_CPU` (#5692)",
            },
            ..Facts::of(Case::plain("cpu_limit"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it asks for `RLIMIT_CPU` (#5692)",
            },
            ..Facts::of(Case {
                name: "cpu_limit-keeps",
                args: &["keeps"],
                ..Case::plain("cpu_limit")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it asks for `RLIMIT_CPU` (#5692)",
            },
            ..Facts::of(Case {
                name: "cpu_limit-threads",
                args: &["threads"],
                ..Case::plain("cpu_limit")
            })
        },
    ],
);
