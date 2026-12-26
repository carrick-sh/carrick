use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Fcntl,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "its manual doesn't have ENOMEM, but a new number takes the same memory as for `dup`. Reusing a closed low descriptor needs none; any other free number asks for memory only after the program's own mistakes, so a call that fails anyway says what it always says",
};
