use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Poll,
    without_memory: &[Came::Refused],
    why: "ENOMEM is in poll(2)",
};
