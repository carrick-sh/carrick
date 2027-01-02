use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
const MOUNT: Option<Container> = Some(Container::WithMounts(
    &[Mounted::new("/a", Mib(1))],
    "it makes pipes with a name in a tree in memory",
));
pub const PROGRAM: Program = Program::manual(
    "pipe_by_path",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: MOUNT,
            after: AFTER,
            ..Facts::of(Case::plain("pipe_by_path"))
        },
        Facts {
            due: Due::With(Slice(7)),
            container: MOUNT,
            after: AFTER,
            ..Facts::of(Case {
                name: "pipe_by_path-by-number",
                args: &["by-number"],
                ..Case::plain("pipe_by_path")
            })
        },
    ],
);
