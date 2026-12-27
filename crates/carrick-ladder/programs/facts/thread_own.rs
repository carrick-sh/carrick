use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "thread_own",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints `getcwd`, `dup`, `prctl` and signal answers directly without `must`, so it may exit 0 when one says ENOMEM",
            ),
            ..Facts::of(Case::plain("thread_own"))
        },
        Facts::of(Case {
            name: "thread_own-family",
            args: &["family"],
            ..Case::plain("thread_own")
        }),
    ],
);
