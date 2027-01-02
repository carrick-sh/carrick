use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "devices",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1))],
            "it makes devices in a tree in memory, and asks whether they open there",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("devices"))
    }],
);
