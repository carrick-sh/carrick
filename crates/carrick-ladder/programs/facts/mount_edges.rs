use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mount_edges",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        // The second is inside of the first. Whoever mounts them has to see that.
        container: Some(Container::WithMounts(
            &[Mounted::new("/a/in/b", Mib(1)), Mounted::new("/a", Mib(1))],
            "it asks about names where one file system ends and another begins",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("mount_edges"))
    }],
);
