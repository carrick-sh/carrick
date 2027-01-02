use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "keeps_room",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1))],
            "it keeps room for files of a tree in memory with 1 MiB, and asks for more than there is",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("keeps_room"))
    }],
);
