use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Writev,
    without_memory: &[Came::Refused, Came::Part],
    why: "write(2) leaves it open what else can go wrong. A pipe has no page for the bytes, or there is no room for a long list. If some bytes are in the pipe already, the answer is how many",
};
