use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "list_and_rename",
    &[
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1))],
                "it lists a folder of a tree in memory that changes",
            )),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("list_and_rename"))
        },
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "it lists a folder of its root that changes",
            )),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "list_and_rename-root",
                args: &["root"],
                ..Case::plain("list_and_rename")
            })
        },
    ],
);
