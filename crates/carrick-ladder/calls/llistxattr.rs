use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Llistxattr,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "listxattr(2) says that the errors of stat(2) can come too, and ENOMEM is one. It wants a place for the path first, and for each link",
};
