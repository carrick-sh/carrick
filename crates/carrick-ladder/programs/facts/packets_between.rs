use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "packets_between",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1))],
            "it moves bytes between a file in a tree in memory and pipes",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("packets_between"))
    }],
);
