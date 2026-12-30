use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "poll",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("poll"))
        },
        Facts {
            otherwise_on_arm64: Some("it asks for `poll`, which only x86-64 has"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "poll-old",
                args: &["old"],
                ..Case::plain("poll")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            otherwise_on_arm64: Some("it asks for `poll`, which only x86-64 has"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            may_never_end: Some("it waits for ever in poll for what a child writes or reads"),
            ..Facts::of(Case {
                name: "poll-old-waits",
                args: &["old-waits"],
                ..Case::plain("poll")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "poll-signals",
                args: &["signals"],
                ..Case::plain("poll")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            may_never_end: Some("it waits for ever in poll for what a child writes or reads"),
            ..Facts::of(Case {
                name: "poll-waits",
                args: &["waits"],
                ..Case::plain("poll")
            })
        },
    ],
);
