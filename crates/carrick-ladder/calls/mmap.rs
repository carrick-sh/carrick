use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Mmap,
    without_memory: &[Came::Refused],
    why: "ENOMEM is in its manual, for a mapping more than there may be",
};
