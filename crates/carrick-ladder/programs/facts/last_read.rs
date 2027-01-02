use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "last_read",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            after: AFTER,
            ..Facts::of(Case::plain("last_read"))
        },
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "it reads a file of its image, writes to it and reads it again",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "last_read-root",
                args: &["root"],
                ..Case::plain("last_read")
            })
        },
    ],
);
