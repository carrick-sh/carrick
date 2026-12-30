use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Pselect6,
    without_memory: &[Came::Refused],
    why: "ENOMEM is in select(2)",
};
