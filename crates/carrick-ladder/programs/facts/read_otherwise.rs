use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "read_otherwise",
    &[Facts {
        due: Due::With(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1)).may_run()],
            "it starts programs from a tree in memory, and asks when they were read",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("read_otherwise"))
    }],
);
