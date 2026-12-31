use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "copyup",
    &[Facts {
        due: Due::With(Slice(6)),
        container: Some(Container::WithARootToWrite(
            "it asks what becomes of the files of its image when it writes to them",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("copyup"))
    }],
);
