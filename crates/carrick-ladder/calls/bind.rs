use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Bind,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "Linux's own pages name no ENOMEM for IPv4, and it says so all the same if there is no room for the port. That comes after the program's own mistakes",
};
