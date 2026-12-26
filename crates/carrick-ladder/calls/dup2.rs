use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Dup2,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in dup(2). Overwriting an already-open descriptor or reusing a closed low one keeps its place and needs no memory. Any other free number asks for memory only after the program's own mistakes, so a call that fails anyway, or that copies a number over itself, says what it always says",
};
