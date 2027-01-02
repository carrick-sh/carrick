use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Renameat2,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in rename(2). It wants a place for each path first, and for each link, and then one for the name",
};
