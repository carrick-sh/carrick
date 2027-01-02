use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Socketpair,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in socketpair(2), and two new numbers may take more memory for the list. Both come after the program's own mistakes",
};
