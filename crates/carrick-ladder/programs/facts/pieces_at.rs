use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pieces_at",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1))],
            "it makes one file in a tree in memory with room for 1 MiB",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("pieces_at"))
    }],
);
