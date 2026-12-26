use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "eventfd2",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("eventfd2"))
        },
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some("it asks for `eventfd`, which only x86-64 has"),
            ..Facts::of(Case {
                name: "eventfd2-old",
                args: &["old"],
                ..Case::plain("eventfd2")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "eventfd2-waits",
                args: &["waits"],
                ..Case::plain("eventfd2")
            })
        },
    ],
);
