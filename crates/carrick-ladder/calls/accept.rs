use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Accept,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in accept(2). It comes after the program's own mistakes",
};
