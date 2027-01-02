use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Pwritev,
    without_memory: &[Came::Refused, Came::Part],
    why: "pwritev(2) leaves it open what else can go wrong, and a file may have no page for the bytes. If some are in already, the answer is how many",
};
