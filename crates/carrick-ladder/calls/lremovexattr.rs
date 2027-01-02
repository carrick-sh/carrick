use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Lremovexattr,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "removexattr(2) says that the errors of stat(2) can come too, and ENOMEM is one. It wants a place for the path, and for each link",
};
