use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Fsetxattr,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "fsetxattr(2) is setxattr(2) for a descriptor, whose errors are those of stat(2) too, and ENOMEM is one. It wants a place for the value and for the attribute",
};
