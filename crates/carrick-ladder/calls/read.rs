use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Read,
    without_memory: &[Came::Refused],
    why: "read(2) leaves it open what else can go wrong. A read of a made-up file such as /proc/<pid>/stat needs room for its text before copying, so it has read nothing",
};
