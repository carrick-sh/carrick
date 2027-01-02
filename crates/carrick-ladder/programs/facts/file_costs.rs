use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "file_costs",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1))],
            "it does all its work in a tree in memory",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it ends at the first call that fails, and says what it answered",
        ),
        ..Facts::of(Case::plain("file_costs"))
    }],
);
