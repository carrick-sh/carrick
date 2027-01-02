use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "filetopipe",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1)), Mounted::new("/b", Mib(1))],
                "it copies between a tree in memory and pipes, and fills another one",
            )),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("filetopipe"))
        },
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "it copies between files of its root and pipes",
            )),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "filetopipe-root",
                args: &["root"],
                ..Case::plain("filetopipe")
            })
        },
    ],
);
