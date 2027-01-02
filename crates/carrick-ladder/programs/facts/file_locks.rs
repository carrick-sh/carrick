use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "file_locks",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1))],
                "it locks a file in a tree in memory",
            )),
            after: AFTER,
            ..Facts::of(Case::plain("file_locks"))
        },
        Facts {
            due: Due::With(Slice(8)),
            after: AFTER,
            ..Facts::of(Case {
                name: "file_locks-others",
                args: &["others"],
                ..Case::plain("file_locks")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: Some(Container::WithARootToWrite("it locks a file in its root")),
            after: AFTER,
            ..Facts::of(Case {
                name: "file_locks-root",
                args: &["root"],
                ..Case::plain("file_locks")
            })
        },
    ],
);
