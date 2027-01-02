use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Fallocate,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "fallocate(2) has ENOSPC for a tree without room, and its pages come after the program's own mistakes",
};
