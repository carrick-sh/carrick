use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Dup,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in dup(2). Reusing a closed low descriptor needs no memory; a brand-new or high number asks for memory only after the program's own mistakes, so a call that fails anyway says what it always says",
};
