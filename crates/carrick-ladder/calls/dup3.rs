use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Dup3,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in dup(2). It gets the memory first, and then the program's own mistakes come before a lack of it. So a call that fails anyway, or that copies a number over itself, says what it always says",
};
