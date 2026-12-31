use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::EpollCreate1,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "ENOMEM is in epoll_create(2). A new number may take more memory for the list, and that comes after the program's own mistakes, as for `dup`",
};
