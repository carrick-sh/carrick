use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Socket,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in socket(2), and a new number may take more memory for the list. Both come after the program's own mistakes",
};
