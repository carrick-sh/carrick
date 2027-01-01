use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Rmdir,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in rmdir(2). It wants a place for the path first, and for each link",
};
