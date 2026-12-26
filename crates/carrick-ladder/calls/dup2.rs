use crate::facts::*;

// Once it needs no memory over a descriptor that is open, as on Linux, `may_ask_for_ever` goes from `alpine-one_by_one`.
pub const CALL: Works = Works {
    call: Call::Dup2,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in dup(2). It gets the memory first, and then the program's own mistakes come before a lack of it. So a call that fails anyway, or that copies a number over itself, says what it always says",
};
