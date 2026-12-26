use crate::facts::*;

// Once it needs no memory over a descriptor that is open, as on Linux, `may_ask_for_ever` goes from `alpine-one_by_one`.
pub const CALL: Works = Works {
    call: Call::Dup2,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in dup(2). Overwriting an already-open descriptor reuses its place and needs no memory. A free number asks for memory only after the program's own mistakes, so a call that fails anyway, or that copies a number over itself, says what it always says",
};
