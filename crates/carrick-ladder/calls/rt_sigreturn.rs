use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::RtSigreturn,
    without_memory: &[Came::Ended],
    why: "if the thread has not yet allocated its frame buffer, lack of memory ends it with SIGSEGV",
};
