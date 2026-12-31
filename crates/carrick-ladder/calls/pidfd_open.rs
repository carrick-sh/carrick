use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::PidfdOpen,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in pidfd_open(2). A new number may take more memory for the list, and that comes after the program's own mistakes, as for `dup`",
};
