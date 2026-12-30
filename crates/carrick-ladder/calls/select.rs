use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Select,
    without_memory: &[Came::Refused],
    why: "ENOMEM is in select(2)",
};
