use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
const MOUNTS: Option<Container> = Some(Container::WithMounts(
    &[Mounted::new("/a/sub/m", Mib(1)), Mounted::new("/a", Mib(1))],
    "it renames in a tree in memory, with a second mount inside it",
));
pub const PROGRAM: Program = Program::manual(
    "renames",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: MOUNTS,
            after: AFTER,
            ..Facts::of(Case::plain("renames"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "it renames in its own folder on the container's root",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "renames-root",
                args: &["root"],
                ..Case::plain("renames")
            })
        },
        Facts {
            due: Due::With(Slice(7)),
            container: MOUNTS,
            after: AFTER,
            ..Facts::of(Case {
                name: "renames-as-another-user",
                args: &["as-another-user"],
                ..Case::plain("renames")
            })
        },
        Facts {
            due: Due::With(Slice(7)),
            container: Some(Container::WithARootToWrite(
                "it renames as another user in its own folder on the container's root",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "renames-root-as-another-user",
                args: &["root-as-another-user"],
                ..Case::plain("renames")
            })
        },
    ],
);
