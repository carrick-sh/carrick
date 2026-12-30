use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Eventfd2,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in eventfd(2). A new number may take more memory for the list, and that comes after the program's own mistakes, as for `dup`",
};
