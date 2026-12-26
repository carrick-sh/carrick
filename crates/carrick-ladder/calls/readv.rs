use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Readv,
    without_memory: &[Came::Refused],
    why: "read(2) leaves it open what else can go wrong. A long list needs room before it reads anything, so it has read nothing",
};
