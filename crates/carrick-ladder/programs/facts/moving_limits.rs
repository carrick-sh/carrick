use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "moving_limits",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1))],
            "it moves bytes into a file in a tree in memory",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("moving_limits"))
    }],
);
