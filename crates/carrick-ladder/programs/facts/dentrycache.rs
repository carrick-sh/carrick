use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-dentrycache",
    "dentrycache",
    &[Facts {
        due: Due::With(Slice(6)),
        container: Some(Container::WithARootToWrite(
            "creates, renames, and unlinks entries in /etc (including /etc/passwd) to check image-layer whiteouts",
        )),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory it panics or aborts, and else it prints what happened",
        ),
        ..Facts::of(Case::plain("dentrycache"))
    }],
);
