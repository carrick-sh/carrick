use crate::facts::*;

// No handler runs for a fault before slice 5. A round counts if the thread was in the middle of its pages. With only one CPU it asks a few
// times, says the same and ends the same.
pub const PROGRAM: Program = Program::manual(
    "rights_beside",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("rights_beside"))
    }],
);
