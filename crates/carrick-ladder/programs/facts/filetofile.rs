use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "filetofile",
    &[
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1)), Mounted::new("/b", Mib(1))],
                "it copies from one tree in memory to another, and fills one of them",
            )),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("filetofile"))
        },
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "it copies from one file of its root to another",
            )),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "filetofile-root",
                args: &["root"],
                ..Case::plain("filetofile")
            })
        },
    ],
);
