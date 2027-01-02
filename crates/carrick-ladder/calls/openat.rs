use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Openat,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in open(2). It wants a place for the path first, and for each link, and then one for its number and for the file. To write, it may have to copy a file of its image, and then it says ENOSPC",
};
