use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "shared_writes",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1))],
            "it fills a tree in memory that has room for 1 MiB",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("shared_writes"))
    }],
);
