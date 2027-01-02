use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Recvmsg,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "a long list of pieces takes memory, before any byte is read. If there's none for a new number, its file is closed, and the program hears MSG_CTRUNC",
};
