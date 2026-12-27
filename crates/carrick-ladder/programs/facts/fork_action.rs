use crate::facts::*;

// A sibling writes a word and then sets a signal action and a resource limit while the first thread forks.
// On real Linux, a child never gets the newer action or limit without the word written before it.
pub const PROGRAM: Program = Program::manual(
    "fork_action",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        ..Facts::of(Case::plain("fork_action"))
    }],
);
