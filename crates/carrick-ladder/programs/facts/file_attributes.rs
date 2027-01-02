use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "file_attributes",
    &[
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1))],
                "it asks what a tree in memory does with attributes, and how it counts them",
            )),
            after: AFTER,
            ..Facts::of(Case::plain("file_attributes"))
        },
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "it makes files with attributes in its own folder on the container's root",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "file_attributes-root",
                args: &["root"],
                ..Case::plain("file_attributes")
            })
        },
        Facts {
            due: Due::With(Slice(7)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1))],
                "its child becomes another user, and asks who may set and read attributes in a tree in memory",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "file_attributes-another-user",
                args: &["another-user"],
                ..Case::plain("file_attributes")
            })
        },
    ],
);
