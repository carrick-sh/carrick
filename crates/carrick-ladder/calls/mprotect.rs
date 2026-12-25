use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Mprotect,
    without_memory: &[Came::Refused],
    why: "ENOMEM is in its manual, for a mapping more than there may be",
};
