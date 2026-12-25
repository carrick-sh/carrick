use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Write,
    without_memory: &[Came::Refused, Came::Part],
    why: "write(2) leaves it open what else can go wrong, and a pipe may have no page for the bytes. If some are in the pipe already, the answer is how many",
};
