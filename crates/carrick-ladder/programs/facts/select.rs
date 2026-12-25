use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "select",
    &[
        Facts {
            due: Due::With(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            ..Facts::of(Case::plain("select"))
        },
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some("it asks for calls that only x86-64 has"),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            ..Facts::of(Case {
                name: "select-old",
                args: &["old"],
                ..Case::plain("select")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "select-signals",
                args: &["signals"],
                ..Case::plain("select")
            })
        },
    ],
);
