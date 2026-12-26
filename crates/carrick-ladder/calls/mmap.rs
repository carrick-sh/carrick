use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Mmap,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in its manual, for a mapping more than there may be. It asks for what a file needs before it holds anything, and then another mistake may come first",
};
