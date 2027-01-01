use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Utimes,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM isn't in utime(2), but it wants a place for the path first, and for each link, as every call with a path",
};
