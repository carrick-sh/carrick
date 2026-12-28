use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "orphaned_group",
    &[Facts {
        due: Due::With(Slice(5)),
        container: Some(Container::Otherwise("it has to be process 1, and says so")),
        ..Facts::of(Case::plain("orphaned_group"))
    }],
);
