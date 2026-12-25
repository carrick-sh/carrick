use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Readv,
    without_memory: &[Came::Refused],
    why: "read(2) leaves it open what else can go wrong. It needs room for its list before it reads anything, so it has read nothing",
};
