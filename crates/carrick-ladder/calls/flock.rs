use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Flock,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "the first lock of a file needs memory for who has it and who waits. flock(2) has ENOLCK for that",
};
