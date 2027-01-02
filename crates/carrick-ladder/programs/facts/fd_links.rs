use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
const MOUNTS: Option<Container> = Some(Container::WithMounts(
    &[Mounted::new("/a", Mib(1)), Mounted::new("/b", Mib(1))],
    "it opens files in two trees in memory, and asks for their names",
));
const DUE: Due = Due::With(Slice(6));
pub const PROGRAM: Program = Program::manual(
    "fd_links",
    &[
        Facts {
            due: DUE,
            container: MOUNTS,
            after: AFTER,
            ..Facts::of(Case::plain("fd_links"))
        },
        Facts {
            due: DUE,
            container: MOUNTS,
            after: AFTER,
            ..Facts::of(Case {
                name: "fd_links-long",
                args: &["long"],
                ..Case::plain("fd_links")
            })
        },
        Facts {
            due: DUE,
            container: MOUNTS,
            after: AFTER,
            ..Facts::of(Case {
                name: "fd_links-kinds",
                args: &["kinds"],
                ..Case::plain("fd_links")
            })
        },
        Facts {
            due: DUE,
            container: MOUNTS,
            after: AFTER,
            ..Facts::of(Case {
                name: "fd_links-through",
                args: &["through"],
                ..Case::plain("fd_links")
            })
        },
        Facts {
            due: DUE,
            container: MOUNTS,
            after: AFTER,
            ..Facts::of(Case {
                name: "fd_links-folder",
                args: &["folder"],
                ..Case::plain("fd_links")
            })
        },
        Facts {
            due: DUE,
            container: MOUNTS,
            after: AFTER,
            ..Facts::of(Case {
                name: "fd_links-threads",
                args: &["threads"],
                ..Case::plain("fd_links")
            })
        },
    ],
);
