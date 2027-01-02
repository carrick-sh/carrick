use crate::facts::*;

/// `against-docker` judges it: [`crate::programs::TIMED_FILES`].
const TREE: Option<Container> = Some(Container::WithMounts(
    &[Mounted::new("/tmp", Mib(128))],
    "it works with files in a tree in memory",
));
const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it ends at the first call that fails, and says what it answered",
);
pub const PROGRAM: Program = Program::manual(
    "file_rounds",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: TREE,
            after: AFTER,
            ..Facts::of(Case {
                name: "file_rounds-small",
                args: &["5 small"],
                ..Case::plain("file_rounds")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: TREE,
            after: AFTER,
            ..Facts::of(Case {
                name: "file_rounds-large",
                args: &["1 large"],
                ..Case::plain("file_rounds")
            })
        },
    ],
);
