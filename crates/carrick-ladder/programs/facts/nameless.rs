use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "nameless",
    &[Facts {
        due: Due::With(Slice(6)),
        // The second one is there so that a first name can go to another file system.
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1)), Mounted::new("/b", Mib(1))],
            "it makes files without a name in a tree in memory, and gives them one",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("nameless"))
    }],
);
