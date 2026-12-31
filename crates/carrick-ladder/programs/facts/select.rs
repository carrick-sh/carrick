use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "select",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            may_never_end: Some("it waits in a call for what a child writes, or for its signal"),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            ..Facts::of(Case::plain("select"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            otherwise_on_arm64: Some("it asks for calls that only x86-64 has"),
            may_never_end: Some("it waits in a call for what a child writes, or for its signal"),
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
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "select-signals",
                args: &["signals"],
                ..Case::plain("select")
            })
        },
    ],
);
