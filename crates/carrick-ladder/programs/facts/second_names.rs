use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
const MOUNTS: Option<Container> = Some(Container::WithMounts(
    &[Mounted::new("/a/m", Mib(1)), Mounted::new("/a", Mib(1))],
    "it links and symlinks in a tree in memory, with a second mount inside it",
));
pub const PROGRAM: Program = Program::manual(
    "second_names",
    &[
        Facts {
            due: Due::With(Slice(6)),
            container: MOUNTS,
            after: AFTER,
            ..Facts::of(Case::plain("second_names"))
        },
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "it links and symlinks in its own folder on the container's root",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "second_names-root",
                args: &["root"],
                ..Case::plain("second_names")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "it gives files of its image more names",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "second_names-image",
                args: &["image"],
                files: Files::Of(Image::Small),
                ..Case::plain("second_names")
            })
        },
        Facts {
            due: Due::With(Slice(7)),
            container: MOUNTS,
            after: AFTER,
            ..Facts::of(Case {
                name: "second_names-as-another-user",
                args: &["as-another-user"],
                ..Case::plain("second_names")
            })
        },
        Facts {
            due: Due::With(Slice(7)),
            container: Some(Container::WithARootToWrite(
                "it links and symlinks as another user in its own folder on the container's root",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "second_names-root-as-another-user",
                args: &["root-as-another-user"],
                ..Case::plain("second_names")
            })
        },
    ],
);
