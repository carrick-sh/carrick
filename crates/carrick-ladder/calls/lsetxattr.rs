use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Lsetxattr,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "setxattr(2) says that the errors of stat(2) can come too, and ENOMEM is one. It wants a place for the value first, and then for the path and the attribute",
};
