use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Mknodat,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in mknod(2). It wants a place for the path first, and for each link, and then one for the file and its name",
};
