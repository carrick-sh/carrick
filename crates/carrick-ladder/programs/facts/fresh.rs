use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "fresh",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1), faults(4), faults(5)],
            "it goes on without a number for a file. Behind its `execve` is an instruction that no CPU has: signal 4 on x86-64, and 5 on arm64",
        ),
        asks_at_its_start: Some("which arguments, registers and descriptors it has"),
        ..Facts::of(Case {
            brings: &["fresh"],
            ..Case::plain("fresh")
        })
    }],
);
