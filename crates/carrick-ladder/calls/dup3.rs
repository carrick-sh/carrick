use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Dup3,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in dup(2). Overwriting an already-open descriptor reuses its place and needs no memory. A free number asks for memory only after the program's own mistakes, so a call that fails anyway says what it always says",
};
