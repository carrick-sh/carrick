use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Truncate,
    without_memory: &[Came::Refused],
    why: "truncate(2) leaves it open what else can go wrong. It wants a place for the path first, and for each link. It may have to copy a file of its image, and then it says ENOSPC",
};
