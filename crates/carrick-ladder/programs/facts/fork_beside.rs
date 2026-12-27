use crate::facts::*;

// It counts a fork if the threads have gone on between the moment before it and the moment after it. That is near it, and no more.
// Each of its sides has a CPU of its own. With only one CPU nothing can meet: then it asks a few times, says the same and ends the same.
pub const PROGRAM: Program = Program::manual(
    "fork_beside",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        stumbles: Stumbles::AtNight("one run takes up to 8 seconds"),
        ..Facts::of(Case::plain("fork_beside"))
    }],
);
