use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "makes_links",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1))],
            "it makes links in a tree in memory, and gives files second names",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        otherwise_on_arm64: Some(
            "it also makes them by the older calls, which only x86-64 has",
        ),
        ..Facts::of(Case::plain("makes_links"))
    }],
);
