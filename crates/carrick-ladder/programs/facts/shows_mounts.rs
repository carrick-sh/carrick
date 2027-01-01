use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "shows_mounts",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1)), Mounted::new("/a/in", Mib(1))],
            "it asks what is mounted",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("shows_mounts"))
    }],
);
