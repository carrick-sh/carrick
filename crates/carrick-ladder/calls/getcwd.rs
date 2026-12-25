use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Getcwd,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in getcwd(3). It wants a place for the path first",
};
