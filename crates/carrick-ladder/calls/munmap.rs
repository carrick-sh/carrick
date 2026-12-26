use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Munmap,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in its manual, for a mapping more than there may be. It can do without a list of its own for a block that a relative has too",
};
