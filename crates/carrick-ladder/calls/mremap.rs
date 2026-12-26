use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Mremap,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in mremap(2). Once all is ready for a move, only page tables can be missing, and those come with the next touch",
};
