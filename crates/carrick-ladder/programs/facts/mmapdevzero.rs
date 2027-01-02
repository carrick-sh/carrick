use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-2",
    "mmapdevzero",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory or a child it says so and ends, and else it prints what happened",
        ),
        container: Some(Container::Otherwise(
            "it maps `/dev/zero`, and only Docker puts that into `/dev`",
        )),
        ..Facts::of(Case::plain("mmapdevzero"))
    }],
);
