use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "becomes",
    &[Facts {
        stumbles: Stumbles::Everywhere(
            "whatever `execve` wants for a small program, it wants here. What it wants besides for a larger one, `fresh` tries in part, and all of it at night",
        ),
        ..Facts::of(Case {
            brings: &["second_program"],
            ..Case::plain("becomes")
        })
    }],
);
