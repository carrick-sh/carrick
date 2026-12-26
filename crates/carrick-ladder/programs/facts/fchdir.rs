use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "fchdir",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on. Without room it ends with 1",
        ),
        ..Facts::of(Case {
            files: Files::Of(Image::Small),
            ..Case::plain("fchdir")
        })
    }],
);
