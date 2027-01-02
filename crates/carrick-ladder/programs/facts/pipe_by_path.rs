use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pipe_by_path",
    &[Facts {
        due: Due::With(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1))],
            "it makes pipes with a name in a tree in memory",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("pipe_by_path"))
    }],
);
