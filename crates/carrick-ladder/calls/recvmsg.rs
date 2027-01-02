use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Recvmsg,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "a long list of pieces takes memory, and so do the numbers of the files that come. Both are there before any byte is read",
};
