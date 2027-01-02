use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::MemfdCreate,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in memfd_create(2). The file is made after the program's own mistakes, and a new number may take more memory for the list",
};
