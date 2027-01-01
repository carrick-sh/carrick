use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Futimesat,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM isn't in utimensat(2), but with a path it wants a place for the path first, and for each link, as every call with one",
};
