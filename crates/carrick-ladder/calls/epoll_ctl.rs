use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::EpollCtl,
    without_memory: &[Came::Refused],
    why: "ENOMEM is in epoll_ctl(2)",
};
