use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "eventfd2",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("eventfd2"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            otherwise_on_arm64: Some("it asks for `eventfd`, which only x86-64 has"),
            ..Facts::of(Case {
                name: "eventfd2-old",
                args: &["old"],
                ..Case::plain("eventfd2")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "eventfd2-waits",
                args: &["waits"],
                ..Case::plain("eventfd2")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "eventfd2-stops",
                args: &["stops"],
                ..Case::plain("eventfd2")
            })
        },
    ],
);
