use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mmap",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case::plain("mmap"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                name: "mmap-descriptors",
                args: &["descriptors"],
                ..Case::plain("mmap")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                name: "mmap-limits",
                args: &["limits"],
                ..Case::plain("mmap")
            })
        },
    ],
);
