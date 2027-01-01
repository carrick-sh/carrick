use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Creat,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in open(2). It wants a place for the path first, and for each link, and then one for its number, for a new file and its name, and for what is open",
};
