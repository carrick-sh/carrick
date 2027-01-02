use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-5",
    "vfs_mount_rw",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithARootToWrite(
            "it asks for a new name in another file system, and that is its root",
        )),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory it says so and ends, and else it prints what happened",
        ),
        ..Facts::of(Case::plain("vfs_mount_rw"))
    }],
);
