use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Pipe2,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "its manual doesn't have ENOMEM, but a new number takes the same memory as for `dup`. It gets that first, and then the program's own mistakes come before a lack of it. So a call that fails anyway says what it always says",
};
