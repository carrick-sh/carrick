use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mapflags",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case::plain("mapflags"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            otherwise_on_arm64: Some(
                "x86-64 has two flags for mmap(2) that arm64 doesn't, and `MAP_SHARED_VALIDATE` refuses a flag that nobody knows",
            ),
            ..Facts::of(Case {
                name: "mapflags-file",
                args: &["file"],
                ..Case::plain("mapflags")
            })
        },
    ],
);
