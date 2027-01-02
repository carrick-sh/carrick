use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-5",
    "overlaysymlink",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory or a child it says so and ends, and else it prints what happened",
        ),
        ..Facts::of(Case {
            files: Files::Of(Image::Small),
            ..Case::plain("overlaysymlink")
        })
    }],
);
