use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Mkdirat,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in mkdir(2). It wants a place for the path first, and for each link, and then one for the folder and its name",
};
