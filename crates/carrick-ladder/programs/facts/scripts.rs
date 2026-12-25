use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "scripts",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            ..Facts::of(Case::plain("scripts"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            otherwise_on_arm64: Some(
                "one program begins at an address that isn't a multiple of 4. arm64 has no instruction there, and says SIGBUS. For x86-64 any address will do, but nobody may run what is in this one: SIGSEGV",
            ),
            ..Facts::of(Case {
                name: "scripts-programs",
                args: &["programs"],
                ..Case::plain("scripts")
            })
        },
    ],
);
