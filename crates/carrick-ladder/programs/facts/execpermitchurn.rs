use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "execpermitchurn",
    &[
        Facts::of(Case::plain("execpermitchurn")),
        // Only so do its children call `execve`.
        Facts::of(Case {
            name: "execpermitchurn-execve",
            env: &["EXECPERMITCHURN_MODE=execve"],
            ..Case::plain("execpermitchurn")
        }),
    ],
);
