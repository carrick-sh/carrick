use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "makes_special",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1))],
            "it makes devices and pipes in a tree in memory",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        otherwise_on_arm64: Some("it also asks the call without a folder, which only x86-64 has"),
        ..Facts::of(Case::plain("makes_special"))
    }],
);
