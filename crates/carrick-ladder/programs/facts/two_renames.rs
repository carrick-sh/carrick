use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "two_renames",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1))],
                "two threads race RENAME_NOREPLACE in a tree in memory",
            )),
            after: AFTER,
            ..Facts::of(Case::plain("two_renames"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "two threads race RENAME_NOREPLACE in its own folder on the container's root",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "two_renames-root",
                args: &["root"],
                ..Case::plain("two_renames")
            })
        },
    ],
);
