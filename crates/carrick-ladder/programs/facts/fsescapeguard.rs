use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-5",
    "fsescapeguard",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory it says so and ends, and else it prints what happened",
        ),
        ..Facts::of(Case {
            files: Files::Of(Image::Small),
            ..Case::plain("fsescapeguard")
        })
    }],
);
