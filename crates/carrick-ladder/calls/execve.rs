use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Execve,
    without_memory: &[Came::Refused],
    why: "ENOMEM is in execve(2)",
};
