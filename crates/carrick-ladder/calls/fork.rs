use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Fork,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in clone(2) and fork(2). If pages that only came along are still unused, they go back in the middle of the fork, and it goes on",
};
