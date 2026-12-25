use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Statx,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in statx(2). It wants a place for the path first, and for each link",
};
