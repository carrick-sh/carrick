use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "play",
    &[Facts {
        otherwise_on_arm64: Some(
            "arm64 has no pipe, dup2 or poll, so its generated sequences differ from x86-64",
        ),
        after: After::ends(
            &[exits(0), exits(1), exits(10)],
            "it exits 1 when a required call such as fork or mmap fails, and 10 when dup3 for the trace descriptor fails",
        ),
        ..Facts::of(Case {
            input: Input::Sequences {
                first: 1,
                count: 100,
            },
            ..Case::plain("play")
        })
    }],
);
