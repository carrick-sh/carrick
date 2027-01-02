use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Mlock,
    without_memory: &[Came::Refused],
    why: "mlock(2) says EAGAIN for pages that can't come",
};
