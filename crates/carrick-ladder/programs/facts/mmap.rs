use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mmap",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on. Without a child or a mapping it gives up",
            ),
            ..Facts::of(Case::plain("mmap"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on. Without a child or a mapping it gives up",
            ),
            ..Facts::of(Case {
                name: "mmap-descriptors",
                args: &["descriptors"],
                files: Files::Of(Image::Small),
                ..Case::plain("mmap")
            })
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on. Without a child or a mapping it gives up",
            ),
            ..Facts::of(Case {
                name: "mmap-limits",
                args: &["limits"],
                ..Case::plain("mmap")
            })
        },
    ],
);
